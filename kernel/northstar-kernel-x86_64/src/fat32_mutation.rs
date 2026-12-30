use super::*;
const MAX_LONG_CREATE_SLOTS: usize = (MAX_LFN_CODE_UNITS + 12) / 13 + 1;
const MAX_WRITE_SECTORS: usize = (MAX_WRITE_BYTES + SECTOR_SIZE - 1) / SECTOR_SIZE + 1;
const MAX_UNLINK_DIRECTORIES: usize = 256;
const MAX_UNLINK_DIRECTORY_CLUSTERS: usize = 512;
const MAX_UNLINK_SCAN_ENTRIES: usize = MAX_DIRECTORY_ENTRIES;
const MAX_REMOVE_TREE_NODES: usize = 256;
const MAX_REMOVE_TREE_CLUSTERS: usize = 512;
const MAX_REMOVE_TREE_DEPTH: usize = 16;
const MAX_REMOVE_TREE_SCAN_ENTRIES: usize = MAX_DIRECTORY_ENTRIES;
const MAX_RENAME_DIRECTORY_PATCHES: usize = 8;
const FAT32_EOC: u32 = FAT32_ENTRY_MASK;

#[derive(Clone, Copy)]
struct FreeClusterScan {
    clusters: [u32; MAX_FILE_CLUSTERS],
    count: usize,
    free_count: u32,
    next_free: u32,
}

#[derive(Clone, Copy)]
struct FsInfoSectorSnapshot {
    lba: u32,
    original: [u8; SECTOR_SIZE],
}

impl FsInfoSectorSnapshot {
    const EMPTY: Self = Self {
        lba: 0,
        original: [0; SECTOR_SIZE],
    };
}

#[derive(Clone, Copy)]
struct FsInfoSnapshot {
    sectors: [FsInfoSectorSnapshot; 2],
    count: usize,
}

#[derive(Clone, Copy)]
struct RemoveTreeNode {
    entry: Entry,
    depth: usize,
}

impl RemoveTreeNode {
    const EMPTY: Self = Self {
        entry: Entry {
            start_cluster: 0,
            size: 0,
            attributes: 0,
            short_name: [0; 11],
            parent_cluster: 0,
            directory_lba: 0,
            directory_offset: 0,
        },
        depth: 0,
    };
}

impl Volume {
    /// Remove one regular file after validating its complete chain and all volume references.
    /// VFAT slots are hidden before mirrored FAT entries are released; failures restore the
    /// chain and directory snapshot when possible, otherwise the name remains hidden.
    pub fn unlink_file<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<(), Error<D::Error>> {
        self.prepare_mutation(device)?;
        let (components, count) = long_path::<D::Error>(path)?;
        let (parent_path, _) = path.rsplit_once('/').unwrap_or(("", path));
        let parent = self.resolve_directory(device, parent_path)?;
        let (entry, lfn_slots, lfn_count) =
            self.find_entry_for_unlink(device, parent, &components[count - 1])?;
        if entry.attributes & 0x10 != 0 {
            return Err(Error::IsDirectory);
        }
        if entry.attributes & 0x01 != 0 {
            return Err(Error::ReadOnly);
        }
        if entry.attributes & 0x08 != 0 {
            return Err(Error::UnsupportedOperation);
        }
        if usize::try_from(entry.size).map_err(|_| Error::FileTooLarge)? > MAX_FILE_BYTES {
            return Err(Error::FileTooLarge);
        }
        let cluster_bytes = self
            .sectors_per_cluster
            .checked_mul(SECTOR_SIZE as u32)
            .ok_or(Error::InvalidGeometry)?;
        let needed = usize::try_from(
            entry
                .size
                .checked_add(cluster_bytes - 1)
                .ok_or(Error::FileTooLarge)?
                / cluster_bytes,
        )
        .map_err(|_| Error::FileTooLarge)?;
        let (chain, chain_count) = self.read_complete_file_chain(device, entry)?;
        if chain_count < needed {
            return Err(Error::ChainTooShort);
        }
        let mut old_values = [0u32; MAX_FILE_CLUSTERS];
        for index in 0..chain_count {
            old_values[index] = self.fat_entry(device, chain[index])?;
        }
        self.ensure_unlink_references(device, entry, &chain[..chain_count])?;
        let fs_info = self.read_valid_fsinfo(device)?;
        let (directory, directory_count) =
            self.mark_entry_deleted(device, entry, &lfn_slots[..lfn_count])?;

        for index in 0..chain_count {
            if let Err(error) = self.set_fat_entry_all(device, chain[index], 0) {
                return Err(self.rollback_unlink(
                    device,
                    &chain[..chain_count],
                    &old_values[..chain_count],
                    &directory,
                    directory_count,
                    fs_info,
                    false,
                    error,
                ));
            }
        }

        if let Some(snapshot) = fs_info {
            if chain_count != 0 {
                let free = match self.scan_free_clusters(device, 1) {
                    Ok(free) => free,
                    Err(error) => {
                        return Err(self.rollback_unlink(
                            device,
                            &chain[..chain_count],
                            &old_values[..chain_count],
                            &directory,
                            directory_count,
                            fs_info,
                            false,
                            error,
                        ));
                    }
                };
                if let Err(error) =
                    self.update_fsinfo(device, snapshot, free.free_count, free.clusters[0])
                {
                    return Err(self.rollback_unlink(
                        device,
                        &chain[..chain_count],
                        &old_values[..chain_count],
                        &directory,
                        directory_count,
                        fs_info,
                        true,
                        error,
                    ));
                }
            }
        }
        Ok(())
    }

    /// Remove one empty directory by Unicode long name or 8.3 alias.
    /// The root and dot entries are never targets; the complete directory chain,
    /// canonical dot entries, emptiness, and volume-wide cluster ownership are checked
    /// before the parent name is hidden or any FAT/FSInfo metadata is changed.
    pub fn remove_directory<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<(), Error<D::Error>> {
        self.prepare_mutation(device)?;
        let (components, count) = long_path::<D::Error>(path)?;
        let name = core::str::from_utf8(components[count - 1].as_slice())
            .map_err(|_| Error::InvalidPath)?;
        if name == "." || name == ".." {
            return Err(Error::InvalidPath);
        }
        let (parent_path, _) = path.rsplit_once('/').unwrap_or(("", path));
        let parent = self.resolve_directory(device, parent_path)?;
        let (entry, lfn_slots, lfn_count) =
            self.find_entry_for_unlink(device, parent, &components[count - 1])?;
        if entry.attributes & 0x10 == 0 {
            return Err(Error::NotDirectory);
        }
        if entry.attributes & 0x01 != 0 {
            return Err(Error::ReadOnly);
        }
        if entry.attributes & 0x08 != 0 || entry.size != 0 {
            return Err(Error::UnsupportedOperation);
        }
        if entry.short_name == *b".          " || entry.short_name == *b"..         " {
            return Err(Error::InvalidPath);
        }
        if entry.start_cluster == self.root_cluster {
            return Err(Error::InvalidPath);
        }
        if entry.start_cluster < 2 || entry.start_cluster > self.max_cluster() {
            return Err(Error::InvalidStartCluster);
        }

        let (chain, chain_count, _) = self.directory_chain(device, entry.start_cluster)?;
        self.validate_empty_directory(device, entry, &chain[..chain_count])?;
        let mut old_values = [0u32; MAX_DIRECTORY_CLUSTERS];
        for index in 0..chain_count {
            old_values[index] = self.fat_entry(device, chain[index])?;
        }
        self.ensure_unlink_references(device, entry, &chain[..chain_count])?;
        let fs_info = self.read_valid_fsinfo(device)?;
        let (directory, directory_count) =
            self.mark_entry_deleted(device, entry, &lfn_slots[..lfn_count])?;

        for index in 0..chain_count {
            if let Err(error) = self.set_fat_entry_all(device, chain[index], 0) {
                return Err(self.rollback_unlink(
                    device,
                    &chain[..chain_count],
                    &old_values[..chain_count],
                    &directory,
                    directory_count,
                    fs_info,
                    false,
                    error,
                ));
            }
        }

        if let Some(snapshot) = fs_info {
            let free = match self.scan_free_clusters(device, 1) {
                Ok(free) => free,
                Err(error) => {
                    return Err(self.rollback_unlink(
                        device,
                        &chain[..chain_count],
                        &old_values[..chain_count],
                        &directory,
                        directory_count,
                        fs_info,
                        false,
                        error,
                    ));
                }
            };
            if let Err(error) =
                self.update_fsinfo(device, snapshot, free.free_count, free.clusters[0])
            {
                return Err(self.rollback_unlink(
                    device,
                    &chain[..chain_count],
                    &old_values[..chain_count],
                    &directory,
                    directory_count,
                    fs_info,
                    true,
                    error,
                ));
            }
        }
        Ok(())
    }

    /// Rename or move one file or directory without replacing an existing target.
    /// The source tree and all owned clusters are validated before any write; file data
    /// clusters are never changed. Directory moves update the canonical `..` entry.
    pub fn rename_path<D: SectorDevice>(
        &self,
        device: &mut D,
        old_path: &str,
        new_path: &str,
    ) -> Result<(), Error<D::Error>> {
        self.prepare_mutation(device)?;
        let (old_components, old_count) = long_path::<D::Error>(old_path)?;
        let (new_components, new_count) = long_path::<D::Error>(new_path)?;
        let old_name = core::str::from_utf8(old_components[old_count - 1].as_slice())
            .map_err(|_| Error::InvalidPath)?;
        let new_name = new_path.rsplit_once('/').map_or(new_path, |(_, name)| name);
        if matches!(old_name, "." | "..") || matches!(new_name, "." | "..") {
            return Err(Error::InvalidPath);
        }

        let (old_parent_path, _) = old_path.rsplit_once('/').unwrap_or(("", old_path));
        let (new_parent_path, _) = new_path.rsplit_once('/').unwrap_or(("", new_path));
        let old_parent = self.resolve_rename_parent(device, old_parent_path)?;
        let new_parent = self.resolve_rename_parent(device, new_parent_path)?;
        let (source, source_lfn_slots, source_lfn_count) =
            self.find_entry_for_unlink(device, old_parent, &old_components[old_count - 1])?;
        if source.short_name == *b".          " || source.short_name == *b"..         " {
            return Err(Error::InvalidPath);
        }

        match self.find_entry_for_unlink(device, new_parent, &new_components[new_count - 1]) {
            Ok((target, _, _))
                if target.parent_cluster == source.parent_cluster
                    && target.directory_lba == source.directory_lba
                    && target.directory_offset == source.directory_offset =>
            {
                if source_lfn_count == 0 {
                    if short_name::<D::Error>(new_name).ok() == Some(source.short_name) {
                        return Ok(());
                    }
                } else {
                    let mut state = LfnState::EMPTY;
                    for slot in &source_lfn_slots[..source_lfn_count] {
                        let mut sector = [0u8; SECTOR_SIZE];
                        self.read_absolute(device, slot.lba, &mut sector)?;
                        let offset = usize::from(slot.offset);
                        state.push(&sector[offset..offset + 32]);
                    }
                    if state
                        .decode(&source.short_name)
                        .is_some_and(|(name, length)| name[..length] == *new_name.as_bytes())
                    {
                        return Ok(());
                    }
                }
            }
            Ok(_) => return Err(Error::FileExists),
            Err(Error::FileNotFound) => {}
            Err(error) => return Err(error),
        }

        let mut source_sector = [0u8; SECTOR_SIZE];
        self.read_absolute(device, source.directory_lba, &mut source_sector)?;
        let source_offset = usize::from(source.directory_offset);
        if source_offset > SECTOR_SIZE - 32 || source_offset % 32 != 0 {
            return Err(Error::InvalidGeometry);
        }
        let mut source_record = [0u8; 32];
        source_record.copy_from_slice(&source_sector[source_offset..source_offset + 32]);
        if source_record[0] == 0
            || source_record[0] == 0xe5
            || source_record[11] != source.attributes
            || source_record[..11] != source.short_name
            || ((u32::from(read_u16(&source_record, 20)) << 16)
                | u32::from(read_u16(&source_record, 26)))
                != source.start_cluster
            || read_u32(&source_record, 28) != source.size
        {
            return Err(Error::UnsupportedOperation);
        }
        if source.attributes & 0x01 != 0 {
            return Err(Error::ReadOnly);
        }
        if source.attributes & 0x08 != 0 || source.attributes & 0xc0 != 0 {
            return Err(Error::UnsupportedOperation);
        }

        let mut nodes = [RemoveTreeNode::EMPTY; MAX_REMOVE_TREE_NODES];
        let mut node_count = 0usize;
        let mut clusters = [0u32; MAX_REMOVE_TREE_CLUSTERS];
        let mut old_values = [0u32; MAX_REMOVE_TREE_CLUSTERS];
        let mut cluster_count = 0usize;
        let mut scanned_entries = 0usize;
        if source.attributes & 0x10 != 0 {
            if source.size != 0
                || source.start_cluster < 2
                || source.start_cluster > self.max_cluster()
            {
                return Err(Error::InvalidStartCluster);
            }
            nodes[0] = RemoveTreeNode {
                entry: source,
                depth: 0,
            };
            node_count = 1;
        } else {
            let (chain, chain_count) = self.read_complete_file_chain(device, source)?;
            let cluster_bytes = self
                .sectors_per_cluster
                .checked_mul(SECTOR_SIZE as u32)
                .ok_or(Error::InvalidGeometry)?;
            let needed = usize::try_from(
                source
                    .size
                    .checked_add(cluster_bytes - 1)
                    .ok_or(Error::FileTooLarge)?
                    / cluster_bytes,
            )
            .map_err(|_| Error::FileTooLarge)?;
            if chain_count < needed {
                return Err(Error::ChainTooShort);
            }
            self.append_remove_tree_clusters(
                device,
                &chain[..chain_count],
                &mut clusters,
                &mut old_values,
                &mut cluster_count,
            )?;
        }

        let mut cursor = 0usize;
        while cursor < node_count {
            let node = nodes[cursor];
            cursor += 1;
            if node.entry.attributes & 0x10 == 0 {
                let (chain, chain_count) = self.read_complete_file_chain(device, node.entry)?;
                let cluster_bytes = self
                    .sectors_per_cluster
                    .checked_mul(SECTOR_SIZE as u32)
                    .ok_or(Error::InvalidGeometry)?;
                let needed = usize::try_from(
                    node.entry
                        .size
                        .checked_add(cluster_bytes - 1)
                        .ok_or(Error::FileTooLarge)?
                        / cluster_bytes,
                )
                .map_err(|_| Error::FileTooLarge)?;
                if chain_count < needed {
                    return Err(Error::ChainTooShort);
                }
                self.append_remove_tree_clusters(
                    device,
                    &chain[..chain_count],
                    &mut clusters,
                    &mut old_values,
                    &mut cluster_count,
                )?;
                continue;
            }

            if node.entry.start_cluster == new_parent {
                return Err(Error::DirectoryCycle);
            }
            let (chain, chain_count, _) = self.directory_chain(device, node.entry.start_cluster)?;
            self.append_remove_tree_clusters(
                device,
                &chain[..chain_count],
                &mut clusters,
                &mut old_values,
                &mut cluster_count,
            )?;
            self.collect_remove_tree_directory(
                device,
                node,
                &chain[..chain_count],
                &mut nodes,
                &mut node_count,
                &mut scanned_entries,
                false,
            )?;
        }
        self.ensure_unlink_references(device, source, &clusters[..cluster_count])?;

        let alias = match short_name::<D::Error>(new_name) {
            Ok(alias) => alias,
            Err(_) => self.find_unique_short_alias_ignoring(
                device,
                new_parent,
                new_name.as_bytes(),
                source,
            )?,
        };
        let destination_lfn_count = if short_name::<D::Error>(new_name).is_ok() {
            0
        } else {
            new_name.encode_utf16().count().div_ceil(13)
        };
        let slot_count = destination_lfn_count
            .checked_add(1)
            .ok_or(Error::DirectoryTooLarge)?;
        if slot_count > MAX_LONG_CREATE_SLOTS {
            return Err(Error::InvalidPath);
        }
        let source_short = DirectorySlot {
            lba: source.directory_lba,
            offset: source.directory_offset,
        };
        let source_slot_count = source_lfn_count
            .checked_add(1)
            .ok_or(Error::DirectoryTooLarge)?;
        let (destination_slots, following) =
            match self.find_directory_run(device, new_parent, slot_count) {
                Ok(run) => run,
                Err(Error::DirectoryFull)
                    if new_parent == source.parent_cluster && slot_count <= source_slot_count =>
                {
                    let mut slots = [DirectorySlot::EMPTY; MAX_LONG_CREATE_SLOTS];
                    if destination_lfn_count == 0 {
                        slots[0] = source_short;
                    } else {
                        slots[..destination_lfn_count]
                            .copy_from_slice(&source_lfn_slots[..destination_lfn_count]);
                        slots[destination_lfn_count] = if destination_lfn_count < source_lfn_count {
                            source_lfn_slots[destination_lfn_count]
                        } else {
                            source_short
                        };
                    }
                    (slots, None)
                }
                Err(error) => return Err(error),
            };
        self.commit_rename_transaction(
            device,
            source,
            &source_lfn_slots[..source_lfn_count],
            source_record,
            &destination_slots[..slot_count],
            destination_lfn_count,
            following,
            alias,
            new_name,
            new_parent,
        )
    }

    fn resolve_rename_parent<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<u32, Error<D::Error>> {
        if path.is_empty() {
            self.validate_vfat_directory(device, self.root_cluster)?;
            return Ok(self.root_cluster);
        }
        let (components, count) = long_path::<D::Error>(path)?;
        let mut visited = [0u32; super::super::MAX_PATH_COMPONENTS + 1];
        let mut visited_count = 1usize;
        visited[0] = self.root_cluster;
        let mut directory = self.root_cluster;
        for component in &components[..count] {
            self.validate_vfat_directory(device, directory)?;
            let entry = self.find_entry(device, directory, component)?;
            if entry.attributes & 0x10 == 0 {
                return Err(Error::NotDirectory);
            }
            if entry.start_cluster < 2 || entry.start_cluster > self.max_cluster() {
                return Err(Error::InvalidStartCluster);
            }
            if visited[..visited_count].contains(&entry.start_cluster) {
                return Err(Error::DirectoryCycle);
            }
            self.validate_rename_directory_dots(device, entry.start_cluster, directory)?;
            visited[visited_count] = entry.start_cluster;
            visited_count += 1;
            directory = entry.start_cluster;
        }
        self.validate_vfat_directory(device, directory)?;
        Ok(directory)
    }

    fn validate_rename_directory_dots<D: SectorDevice>(
        &self,
        device: &mut D,
        directory: u32,
        parent: u32,
    ) -> Result<(), Error<D::Error>> {
        if directory < 2 || directory > self.max_cluster() {
            return Err(Error::InvalidStartCluster);
        }
        self.directory_chain(device, directory)?;
        let lba = self.cluster_sector_lba(directory, 0)?;
        let mut sector = [0u8; SECTOR_SIZE];
        self.read_absolute(device, lba, &mut sector)?;
        let dot = &sector[..32];
        let dotdot = &sector[32..64];
        let dot_cluster = (u32::from(read_u16(dot, 20)) << 16) | u32::from(read_u16(dot, 26));
        let dotdot_high = read_u16(dotdot, 20);
        let dotdot_cluster = (u32::from(dotdot_high) << 16) | u32::from(read_u16(dotdot, 26));
        let expected_parent = if parent == self.root_cluster {
            0
        } else {
            parent
        };
        let parent_matches = dotdot_cluster == expected_parent
            || (parent == self.root_cluster && dotdot_cluster == self.root_cluster);
        if dot[..11] != *b".          "
            || dot[11] != 0x10
            || read_u16(dot, 20) & 0xf000 != 0
            || dot_cluster != directory
            || read_u32(dot, 28) != 0
            || dotdot[..11] != *b"..         "
            || dotdot[11] != 0x10
            || dotdot_high & 0xf000 != 0
            || !parent_matches
            || read_u32(dotdot, 28) != 0
        {
            return Err(Error::UnsupportedOperation);
        }
        Ok(())
    }

    fn find_unique_short_alias_ignoring<D: SectorDevice>(
        &self,
        device: &mut D,
        directory: u32,
        long_name: &[u8],
        excluded: Entry,
    ) -> Result<[u8; 11], Error<D::Error>> {
        let mut used = [false; MAX_DIRECTORY_ENTRIES + 2];
        self.scan_directory(device, directory, |record, state, lba, offset| {
            if record[11] == 0x0f {
                state.push(record);
                return Ok(false);
            }
            if record[0] == 0xe5 {
                state.reset();
                return Ok(false);
            }
            let alias: [u8; 11] = record[..11]
                .try_into()
                .map_err(|_| Error::InvalidGeometry)?;
            let is_source = directory == excluded.parent_cluster
                && lba == excluded.directory_lba
                && offset == excluded.directory_offset;
            if !is_source {
                super::super::mark_short_alias_suffix(long_name, &alias, &mut used);
                if record[11] & 0x08 == 0 {
                    if let Some((decoded, length)) = state.decode(&alias) {
                        if let Ok(decoded) = core::str::from_utf8(&decoded[..length]) {
                            if let Ok(short) = short_name::<D::Error>(decoded) {
                                super::super::mark_short_alias_suffix(long_name, &short, &mut used);
                            }
                        }
                    }
                }
            }
            state.reset();
            Ok(false)
        })?;
        for suffix in 1..=MAX_DIRECTORY_ENTRIES + 1 {
            if !used[suffix] {
                return Ok(super::super::short_alias_for_lfn_name(long_name, suffix));
            }
        }
        Err(Error::FileExists)
    }

    fn commit_rename_transaction<D: SectorDevice>(
        &self,
        device: &mut D,
        source: Entry,
        source_lfn_slots: &[DirectorySlot],
        source_record: [u8; 32],
        destination_slots: &[DirectorySlot],
        destination_lfn_count: usize,
        following: Option<DirectorySlot>,
        alias: [u8; 11],
        new_name: &str,
        new_parent: u32,
    ) -> Result<(), Error<D::Error>> {
        if destination_slots.is_empty()
            || destination_slots.len() != destination_lfn_count + 1
            || source_lfn_slots.len() >= MAX_LONG_CREATE_SLOTS
        {
            return Err(Error::InvalidGeometry);
        }
        let mut patches = [DirectoryPatch::EMPTY; MAX_RENAME_DIRECTORY_PATCHES];
        let mut patch_count = 0usize;
        for slot in source_lfn_slots
            .iter()
            .copied()
            .chain(core::iter::once(DirectorySlot {
                lba: source.directory_lba,
                offset: source.directory_offset,
            }))
        {
            let index = self.stage_directory_patch(device, &mut patches, &mut patch_count, slot)?;
            let offset = usize::from(slot.offset);
            let record = &patches[index].updated[offset..offset + 32];
            if record[0] == 0 || record[0] == 0xe5 {
                return Err(Error::UnsupportedOperation);
            }
            if slot.lba == source.directory_lba && slot.offset == source.directory_offset {
                if record[11] != source.attributes
                    || record[..11] != source.short_name
                    || ((u32::from(read_u16(record, 20)) << 16) | u32::from(read_u16(record, 26)))
                        != source.start_cluster
                    || read_u32(record, 28) != source.size
                {
                    return Err(Error::UnsupportedOperation);
                }
            } else if record[11] != 0x0f {
                return Err(Error::UnsupportedOperation);
            }
        }
        for slot in destination_slots {
            let index =
                self.stage_directory_patch(device, &mut patches, &mut patch_count, *slot)?;
            let first = patches[index].updated[usize::from(slot.offset)];
            let reuses_source_slot = source.parent_cluster == new_parent
                && (source_lfn_slots.contains(slot)
                    || *slot
                        == (DirectorySlot {
                            lba: source.directory_lba,
                            offset: source.directory_offset,
                        }));
            if first != 0 && first != 0xe5 && !reuses_source_slot {
                return Err(Error::FileExists);
            }
        }
        if let Some(slot) = following {
            let index = self.stage_directory_patch(device, &mut patches, &mut patch_count, slot)?;
            if patches[index].updated[usize::from(slot.offset)] != 0 {
                return Err(Error::UnsupportedOperation);
            }
        }

        let moving_directory = source.attributes & 0x10 != 0 && source.parent_cluster != new_parent;
        let mut dotdot_slot = None;
        if moving_directory {
            let lba = self.cluster_sector_lba(source.start_cluster, 0)?;
            let slot = DirectorySlot { lba, offset: 32 };
            let index = self.stage_directory_patch(device, &mut patches, &mut patch_count, slot)?;
            let offset = usize::from(slot.offset);
            let dotdot = &patches[index].updated[offset..offset + 32];
            let parent_cluster =
                (u32::from(read_u16(dotdot, 20)) << 16) | u32::from(read_u16(dotdot, 26));
            let expected_parent = if source.parent_cluster == self.root_cluster {
                0
            } else {
                source.parent_cluster
            };
            if dotdot[..11] != *b"..         "
                || dotdot[11] != 0x10
                || read_u16(dotdot, 20) & 0xf000 != 0
                || (parent_cluster != expected_parent
                    && !(source.parent_cluster == self.root_cluster
                        && parent_cluster == self.root_cluster))
            {
                return Err(Error::UnsupportedOperation);
            }
            let new_parent_cluster = if new_parent == self.root_cluster {
                0
            } else {
                new_parent
            };
            patches[index].updated[offset + 20..offset + 22]
                .copy_from_slice(&((new_parent_cluster >> 16) as u16).to_le_bytes());
            patches[index].updated[offset + 26..offset + 28]
                .copy_from_slice(&(new_parent_cluster as u16).to_le_bytes());
            dotdot_slot = Some(slot);
        }

        let mut records = [[0u8; 32]; MAX_LONG_CREATE_SLOTS];
        for (index, record) in records[..destination_lfn_count].iter_mut().enumerate() {
            let ordinal = (destination_lfn_count - index) as u8;
            *record = super::super::encode_lfn_entry(
                new_name.as_bytes(),
                &alias,
                ordinal,
                destination_lfn_count as u8,
            );
        }
        let mut moved_short = source_record;
        moved_short[..11].copy_from_slice(&alias);
        records[destination_lfn_count] = moved_short;
        for (slot, record) in destination_slots[..destination_lfn_count]
            .iter()
            .zip(records[..destination_lfn_count].iter())
        {
            let index =
                self.stage_directory_patch(device, &mut patches, &mut patch_count, *slot)?;
            let offset = usize::from(slot.offset);
            patches[index].updated[offset..offset + 32].copy_from_slice(record);
        }
        if let Some(slot) = following {
            let index = self.stage_directory_patch(device, &mut patches, &mut patch_count, slot)?;
            patches[index].updated[usize::from(slot.offset)] = 0;
        }

        let destination_short = destination_slots[destination_lfn_count];
        let destination_short_index =
            self.patch_index(&patches, patch_count, destination_short.lba)?;
        let source_short = DirectorySlot {
            lba: source.directory_lba,
            offset: source.directory_offset,
        };
        let source_short_index = self.patch_index(&patches, patch_count, source_short.lba)?;

        if self.supports_atomic_rename() {
            let destination_offset = usize::from(destination_short.offset);
            patches[destination_short_index].updated[destination_offset..destination_offset + 32]
                .copy_from_slice(&records[destination_lfn_count]);
            for slot in source_lfn_slots {
                if !destination_slots.contains(slot) {
                    let index = self.patch_index(&patches, patch_count, slot.lba)?;
                    patches[index].updated[usize::from(slot.offset)] = 0xe5;
                }
            }
            if !destination_slots.contains(&source_short) {
                patches[source_short_index].updated[usize::from(source_short.offset)] = 0xe5;
            }
            return self.journaled_directory_transaction(device, &patches[..patch_count]);
        }

        let mut attempted = [0usize; MAX_RENAME_DIRECTORY_PATCHES];
        let mut attempted_count = 0usize;

        let mut destination_lfn_lbas = [0u32; MAX_RENAME_DIRECTORY_PATCHES];
        let mut destination_lfn_lba_count = 0usize;
        for slot in destination_slots[..destination_lfn_count]
            .iter()
            .copied()
            .chain(following)
        {
            if !destination_lfn_lbas[..destination_lfn_lba_count].contains(&slot.lba) {
                destination_lfn_lbas[destination_lfn_lba_count] = slot.lba;
                destination_lfn_lba_count += 1;
            }
        }
        for lba in &destination_lfn_lbas[..destination_lfn_lba_count] {
            let index = self.patch_index(&patches, patch_count, *lba)?;
            if let Err(error) = self.write_rename_patch(
                device,
                &patches,
                index,
                &mut attempted,
                &mut attempted_count,
            ) {
                return Err(self.rollback_rename_transaction(
                    device,
                    &patches,
                    &attempted[..attempted_count],
                    source_lfn_slots,
                    source_short,
                    destination_slots,
                    following,
                    error,
                ));
            }
        }
        if let Some(slot) = dotdot_slot {
            let index = self.patch_index(&patches, patch_count, slot.lba)?;
            if let Err(error) = self.write_rename_patch(
                device,
                &patches,
                index,
                &mut attempted,
                &mut attempted_count,
            ) {
                return Err(self.rollback_rename_transaction(
                    device,
                    &patches,
                    &attempted[..attempted_count],
                    source_lfn_slots,
                    source_short,
                    destination_slots,
                    following,
                    error,
                ));
            }
        }

        let destination_offset = usize::from(destination_short.offset);
        patches[destination_short_index].updated[destination_offset..destination_offset + 32]
            .copy_from_slice(&records[destination_lfn_count]);
        if let Err(error) = self.write_rename_patch(
            device,
            &patches,
            destination_short_index,
            &mut attempted,
            &mut attempted_count,
        ) {
            return Err(self.rollback_rename_transaction(
                device,
                &patches,
                &attempted[..attempted_count],
                source_lfn_slots,
                source_short,
                destination_slots,
                following,
                error,
            ));
        }

        let mut source_lfn_lbas = [0u32; MAX_RENAME_DIRECTORY_PATCHES];
        let mut source_lfn_lba_count = 0usize;
        for slot in source_lfn_slots {
            if destination_slots.contains(slot) {
                continue;
            }
            let offset = usize::from(slot.offset);
            let index = self.patch_index(&patches, patch_count, slot.lba)?;
            patches[index].updated[offset] = 0xe5;
            if !source_lfn_lbas[..source_lfn_lba_count].contains(&slot.lba) {
                source_lfn_lbas[source_lfn_lba_count] = slot.lba;
                source_lfn_lba_count += 1;
            }
        }
        for lba in &source_lfn_lbas[..source_lfn_lba_count] {
            let index = self.patch_index(&patches, patch_count, *lba)?;
            if let Err(error) = self.write_rename_patch(
                device,
                &patches,
                index,
                &mut attempted,
                &mut attempted_count,
            ) {
                return Err(self.rollback_rename_transaction(
                    device,
                    &patches,
                    &attempted[..attempted_count],
                    source_lfn_slots,
                    source_short,
                    destination_slots,
                    following,
                    error,
                ));
            }
        }
        if !destination_slots.contains(&source_short) {
            patches[source_short_index].updated[usize::from(source_short.offset)] = 0xe5;
            if let Err(error) = self.write_rename_patch(
                device,
                &patches,
                source_short_index,
                &mut attempted,
                &mut attempted_count,
            ) {
                return Err(self.rollback_rename_transaction(
                    device,
                    &patches,
                    &attempted[..attempted_count],
                    source_lfn_slots,
                    source_short,
                    destination_slots,
                    following,
                    error,
                ));
            }
        }
        Ok(())
    }

    fn patch_index<const PATCH_CAPACITY: usize, E>(
        &self,
        patches: &[DirectoryPatch; PATCH_CAPACITY],
        patch_count: usize,
        lba: u32,
    ) -> Result<usize, Error<E>> {
        patches[..patch_count]
            .iter()
            .position(|patch| patch.lba == lba)
            .ok_or(Error::InvalidGeometry)
    }

    fn write_rename_patch<const PATCH_CAPACITY: usize, D: SectorDevice>(
        &self,
        device: &mut D,
        patches: &[DirectoryPatch; PATCH_CAPACITY],
        index: usize,
        attempted: &mut [usize; PATCH_CAPACITY],
        attempted_count: &mut usize,
    ) -> Result<(), Error<D::Error>> {
        if !attempted[..*attempted_count].contains(&index) {
            if *attempted_count == attempted.len() {
                return Err(Error::DirectoryTooLarge);
            }
            attempted[*attempted_count] = index;
            *attempted_count += 1;
        }
        self.write_absolute(device, patches[index].lba, &patches[index].updated)?;
        let mut observed = [0u8; SECTOR_SIZE];
        self.read_absolute(device, patches[index].lba, &mut observed)?;
        if observed != patches[index].updated {
            return Err(Error::PartialCopy);
        }
        Ok(())
    }

    fn rollback_rename_transaction<const PATCH_CAPACITY: usize, D: SectorDevice>(
        &self,
        device: &mut D,
        patches: &[DirectoryPatch; PATCH_CAPACITY],
        attempted: &[usize],
        source_lfn_slots: &[DirectorySlot],
        source_short: DirectorySlot,
        destination_slots: &[DirectorySlot],
        following: Option<DirectorySlot>,
        error: Error<D::Error>,
    ) -> Error<D::Error> {
        if self.restore_rename_patches(device, patches, attempted) {
            return error;
        }
        let mut source_slots = [DirectorySlot::EMPTY; MAX_LONG_CREATE_SLOTS];
        source_slots[..source_lfn_slots.len()].copy_from_slice(source_lfn_slots);
        source_slots[source_lfn_slots.len()] = source_short;
        self.hide_rename_slots_best_effort(device, &source_slots[..source_lfn_slots.len() + 1]);
        self.hide_rename_slots_best_effort(device, destination_slots);
        if let Some(slot) = following {
            let _ = slot;
        }
        Error::PartialCopy
    }

    fn restore_rename_patches<const PATCH_CAPACITY: usize, D: SectorDevice>(
        &self,
        device: &mut D,
        patches: &[DirectoryPatch; PATCH_CAPACITY],
        attempted: &[usize],
    ) -> bool {
        let mut restored = true;
        for &index in attempted.iter().rev() {
            let _ = self.write_absolute(device, patches[index].lba, &patches[index].original);
            let mut observed = [0u8; SECTOR_SIZE];
            let verified = self
                .read_absolute(device, patches[index].lba, &mut observed)
                .is_ok()
                && observed == patches[index].original;
            restored &= verified;
        }
        restored
    }

    fn hide_rename_slots_best_effort<D: SectorDevice>(
        &self,
        device: &mut D,
        slots: &[DirectorySlot],
    ) {
        let mut processed = [0u32; MAX_RENAME_DIRECTORY_PATCHES];
        let mut processed_count = 0usize;
        for slot in slots {
            if processed[..processed_count].contains(&slot.lba) {
                continue;
            }
            processed[processed_count] = slot.lba;
            processed_count += 1;
            let mut sector = [0u8; SECTOR_SIZE];
            if self.read_absolute(device, slot.lba, &mut sector).is_err() {
                continue;
            }
            for candidate in slots.iter().filter(|candidate| candidate.lba == slot.lba) {
                let offset = usize::from(candidate.offset);
                if offset <= SECTOR_SIZE - 32 && offset % 32 == 0 {
                    sector[offset] = 0xe5;
                }
            }
            let _ = self.write_absolute(device, slot.lba, &sector);
            let mut observed = [0u8; SECTOR_SIZE];
            let _ = self.read_absolute(device, slot.lba, &mut observed);
        }
    }

    /// Remove a directory and its complete bounded subtree. All entries, VFAT sequences,
    /// cluster chains, and volume-wide references are checked before the first write. The
    /// requested parent entry is hidden first; on an uncertain rollback it stays hidden so
    /// no visible name can reach a cluster that may already have been released.
    #[inline(never)]
    pub fn remove_tree<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<(), Error<D::Error>> {
        self.prepare_mutation(device)?;
        let (components, count) = long_path::<D::Error>(path)?;
        let name = core::str::from_utf8(components[count - 1].as_slice())
            .map_err(|_| Error::InvalidPath)?;
        if name == "." || name == ".." {
            return Err(Error::InvalidPath);
        }
        let (parent_path, _) = path.rsplit_once('/').unwrap_or(("", path));
        let parent = self.resolve_directory(device, parent_path)?;
        self.validate_vfat_directory(device, parent)?;
        let (target, lfn_slots, lfn_count) =
            self.find_entry_for_unlink(device, parent, &components[count - 1])?;
        if target.attributes & 0x10 == 0 {
            return Err(Error::NotDirectory);
        }
        if target.attributes & 0x01 != 0 {
            return Err(Error::ReadOnly);
        }
        if target.attributes & 0x08 != 0 || target.attributes & 0xc0 != 0 || target.size != 0 {
            return Err(Error::UnsupportedOperation);
        }
        if target.short_name == *b".          " || target.short_name == *b"..         " {
            return Err(Error::InvalidPath);
        }
        if target.start_cluster == self.root_cluster {
            return Err(Error::InvalidPath);
        }
        if target.start_cluster < 2 || target.start_cluster > self.max_cluster() {
            return Err(Error::InvalidStartCluster);
        }

        let mut nodes = [RemoveTreeNode::EMPTY; MAX_REMOVE_TREE_NODES];
        nodes[0] = RemoveTreeNode {
            entry: target,
            depth: 0,
        };
        let mut node_count = 1usize;
        let mut clusters = [0u32; MAX_REMOVE_TREE_CLUSTERS];
        let mut old_values = [0u32; MAX_REMOVE_TREE_CLUSTERS];
        let mut cluster_count = 0usize;
        let mut scanned_entries = 0usize;
        let mut cursor = 0usize;
        while cursor < node_count {
            let node = nodes[cursor];
            cursor += 1;
            if node.entry.attributes & 0x10 == 0 {
                let (chain, chain_count) = self.read_complete_file_chain(device, node.entry)?;
                let cluster_bytes = self
                    .sectors_per_cluster
                    .checked_mul(SECTOR_SIZE as u32)
                    .ok_or(Error::InvalidGeometry)?;
                let needed = usize::try_from(
                    node.entry
                        .size
                        .checked_add(cluster_bytes - 1)
                        .ok_or(Error::FileTooLarge)?
                        / cluster_bytes,
                )
                .map_err(|_| Error::FileTooLarge)?;
                if chain_count < needed {
                    return Err(Error::ChainTooShort);
                }
                self.append_remove_tree_clusters(
                    device,
                    &chain[..chain_count],
                    &mut clusters,
                    &mut old_values,
                    &mut cluster_count,
                )?;
                continue;
            }

            let (chain, chain_count, _) = self.directory_chain(device, node.entry.start_cluster)?;
            self.append_remove_tree_clusters(
                device,
                &chain[..chain_count],
                &mut clusters,
                &mut old_values,
                &mut cluster_count,
            )?;
            self.collect_remove_tree_directory(
                device,
                node,
                &chain[..chain_count],
                &mut nodes,
                &mut node_count,
                &mut scanned_entries,
                true,
            )?;
        }

        self.ensure_unlink_references(device, target, &clusters[..cluster_count])?;
        let fs_info = self.read_valid_fsinfo(device)?;
        let (directory, directory_count) =
            self.mark_entry_deleted(device, target, &lfn_slots[..lfn_count])?;

        for index in 0..cluster_count {
            if let Err(error) = self.set_fat_entry_all(device, clusters[index], 0) {
                return Err(self.rollback_remove_tree(
                    device,
                    &clusters[..=index],
                    &old_values[..=index],
                    &directory,
                    directory_count,
                    target.directory_lba,
                    fs_info,
                    false,
                    error,
                ));
            }
        }

        if let Some(snapshot) = fs_info {
            let free = match self.scan_free_clusters(device, 1) {
                Ok(free) => free,
                Err(error) => {
                    return Err(self.rollback_remove_tree(
                        device,
                        &clusters[..cluster_count],
                        &old_values[..cluster_count],
                        &directory,
                        directory_count,
                        target.directory_lba,
                        fs_info,
                        false,
                        error,
                    ));
                }
            };
            if let Err(error) =
                self.update_fsinfo(device, snapshot, free.free_count, free.clusters[0])
            {
                return Err(self.rollback_remove_tree(
                    device,
                    &clusters[..cluster_count],
                    &old_values[..cluster_count],
                    &directory,
                    directory_count,
                    target.directory_lba,
                    fs_info,
                    true,
                    error,
                ));
            }
        }
        Ok(())
    }

    fn validate_vfat_directory<D: SectorDevice>(
        &self,
        device: &mut D,
        directory: u32,
    ) -> Result<(), Error<D::Error>> {
        let (chain, chain_count, _) = self.directory_chain(device, directory)?;
        let mut state = LfnState::EMPTY;
        let mut pending_lfn = false;
        let mut scanned = 0usize;
        let mut end_seen = false;
        for &cluster in &chain[..chain_count] {
            for sector_index in 0..self.sectors_per_cluster {
                let lba = self.cluster_sector_lba(cluster, sector_index)?;
                let mut sector = [0u8; SECTOR_SIZE];
                self.read_absolute(device, lba, &mut sector)?;
                for record in sector.chunks_exact(32) {
                    if end_seen {
                        break;
                    }
                    if scanned == MAX_DIRECTORY_ENTRIES {
                        return Err(Error::DirectoryTooLarge);
                    }
                    scanned += 1;
                    if record[0] == 0 {
                        if pending_lfn {
                            return Err(Error::UnsupportedOperation);
                        }
                        end_seen = true;
                        break;
                    }
                    if record[0] == 0xe5 {
                        if pending_lfn {
                            return Err(Error::UnsupportedOperation);
                        }
                        state.reset();
                        continue;
                    }
                    if record[11] == 0x0f {
                        pending_lfn = true;
                        state.push(record);
                        continue;
                    }
                    let alias: [u8; 11] = record[..11]
                        .try_into()
                        .map_err(|_| Error::InvalidGeometry)?;
                    if pending_lfn && state.decode(&alias).is_none() {
                        return Err(Error::UnsupportedOperation);
                    }
                    pending_lfn = false;
                    state.reset();
                }
                if end_seen {
                    break;
                }
            }
            if end_seen {
                break;
            }
        }
        if pending_lfn {
            return Err(Error::UnsupportedOperation);
        }
        Ok(())
    }

    fn append_remove_tree_clusters<D: SectorDevice>(
        &self,
        device: &mut D,
        chain: &[u32],
        clusters: &mut [u32; MAX_REMOVE_TREE_CLUSTERS],
        old_values: &mut [u32; MAX_REMOVE_TREE_CLUSTERS],
        cluster_count: &mut usize,
    ) -> Result<(), Error<D::Error>> {
        for &cluster in chain {
            if clusters[..*cluster_count].contains(&cluster) {
                return Err(Error::CrossLinked);
            }
            if *cluster_count == clusters.len() {
                return Err(Error::DirectoryTooLarge);
            }
            clusters[*cluster_count] = cluster;
            old_values[*cluster_count] = self.fat_entry(device, cluster)?;
            *cluster_count += 1;
        }
        Ok(())
    }

    fn collect_remove_tree_directory<D: SectorDevice>(
        &self,
        device: &mut D,
        node: RemoveTreeNode,
        chain: &[u32],
        nodes: &mut [RemoveTreeNode; MAX_REMOVE_TREE_NODES],
        node_count: &mut usize,
        scanned_entries: &mut usize,
        reject_readonly: bool,
    ) -> Result<(), Error<D::Error>> {
        let expected_parent = if node.entry.parent_cluster == self.root_cluster {
            0
        } else {
            node.entry.parent_cluster
        };
        let mut dots_seen = 0usize;
        let mut state = LfnState::EMPTY;
        let mut pending_lfn = false;
        let mut end_seen = false;
        for &cluster in chain {
            for sector_index in 0..self.sectors_per_cluster {
                let lba = self.cluster_sector_lba(cluster, sector_index)?;
                let mut sector = [0u8; SECTOR_SIZE];
                self.read_absolute(device, lba, &mut sector)?;
                for (slot, record) in sector.chunks_exact(32).enumerate() {
                    if end_seen {
                        break;
                    }
                    if *scanned_entries == MAX_REMOVE_TREE_SCAN_ENTRIES {
                        return Err(Error::DirectoryTooLarge);
                    }
                    *scanned_entries += 1;
                    if record[0] == 0 {
                        if pending_lfn || dots_seen != 2 {
                            return Err(Error::UnsupportedOperation);
                        }
                        end_seen = true;
                        break;
                    }
                    if record[0] == 0xe5 {
                        if pending_lfn || dots_seen < 2 {
                            return Err(Error::UnsupportedOperation);
                        }
                        state.reset();
                        continue;
                    }
                    if record[11] == 0x0f {
                        if dots_seen < 2 {
                            return Err(Error::UnsupportedOperation);
                        }
                        pending_lfn = true;
                        state.push(record);
                        continue;
                    }
                    let alias: [u8; 11] = record[..11]
                        .try_into()
                        .map_err(|_| Error::InvalidGeometry)?;
                    if pending_lfn && state.decode(&alias).is_none() {
                        return Err(Error::UnsupportedOperation);
                    }
                    pending_lfn = false;
                    state.reset();
                    let high = read_u16(record, 20);
                    if high & 0xf000 != 0 {
                        return Err(Error::InvalidStartCluster);
                    }
                    let start_cluster = (u32::from(high) << 16) | u32::from(read_u16(record, 26));
                    let size = read_u32(record, 28);
                    if dots_seen < 2 {
                        let expected_name = if dots_seen == 0 {
                            *b".          "
                        } else {
                            *b"..         "
                        };
                        let expected_cluster = if dots_seen == 0 {
                            node.entry.start_cluster
                        } else {
                            expected_parent
                        };
                        let parent_matches = dots_seen != 1
                            || start_cluster == expected_cluster
                            || (node.entry.parent_cluster == self.root_cluster
                                && start_cluster == self.root_cluster);
                        if alias != expected_name
                            || record[11] != 0x10
                            || size != 0
                            || !parent_matches
                            || (dots_seen == 0 && start_cluster != expected_cluster)
                        {
                            return Err(Error::UnsupportedOperation);
                        }
                        dots_seen += 1;
                        continue;
                    }
                    if alias == *b".          " || alias == *b"..         " {
                        return Err(Error::UnsupportedOperation);
                    }
                    let attributes = record[11];
                    if attributes & 0x08 != 0 || attributes & 0xc0 != 0 {
                        return Err(Error::UnsupportedOperation);
                    }
                    if reject_readonly && attributes & 0x01 != 0 {
                        return Err(Error::ReadOnly);
                    }
                    let offset = u16::try_from(slot * 32).map_err(|_| Error::InvalidGeometry)?;
                    let child = Entry {
                        start_cluster,
                        size,
                        attributes,
                        short_name: alias,
                        parent_cluster: node.entry.start_cluster,
                        directory_lba: lba,
                        directory_offset: offset,
                    };
                    if attributes & 0x10 != 0 {
                        if size != 0 || start_cluster < 2 || start_cluster > self.max_cluster() {
                            return Err(Error::InvalidStartCluster);
                        }
                    } else if start_cluster == 0 && size != 0 {
                        return Err(Error::InvalidStartCluster);
                    }
                    let depth = node.depth.checked_add(1).ok_or(Error::DirectoryTooLarge)?;
                    if depth > MAX_REMOVE_TREE_DEPTH || *node_count == nodes.len() {
                        return Err(Error::DirectoryTooLarge);
                    }
                    nodes[*node_count] = RemoveTreeNode {
                        entry: child,
                        depth,
                    };
                    *node_count += 1;
                }
                if end_seen {
                    break;
                }
            }
            if end_seen {
                break;
            }
        }
        if pending_lfn || dots_seen != 2 {
            return Err(Error::UnsupportedOperation);
        }
        Ok(())
    }

    fn rollback_remove_tree<D: SectorDevice>(
        &self,
        device: &mut D,
        clusters: &[u32],
        old_values: &[u32],
        directory: &[DirectoryPatch; MAX_DIRECTORY_PATCHES],
        directory_count: usize,
        target_lba: u32,
        fs_info: Option<FsInfoSnapshot>,
        restore_fsinfo: bool,
        error: Error<D::Error>,
    ) -> Error<D::Error> {
        let fsinfo_restored = if restore_fsinfo {
            fs_info.map_or(true, |snapshot| self.restore_fsinfo(device, snapshot))
        } else {
            true
        };
        let clusters_restored = self.restore_file_chain(device, clusters, old_values);
        let directory_restored = fsinfo_restored
            && clusters_restored
            && self.restore_remove_tree_directory(device, directory, directory_count, target_lba);
        if fsinfo_restored && clusters_restored && directory_restored {
            error
        } else {
            Error::PartialCopy
        }
    }

    fn restore_remove_tree_directory<D: SectorDevice>(
        &self,
        device: &mut D,
        patches: &[DirectoryPatch; MAX_DIRECTORY_PATCHES],
        patch_count: usize,
        target_lba: u32,
    ) -> bool {
        let Some(target_index) = patches[..patch_count]
            .iter()
            .position(|patch| patch.lba == target_lba)
        else {
            return false;
        };
        for index in (0..patch_count).rev() {
            if index != target_index
                && !self.restore_sector(device, patches[index].lba, &patches[index].original)
            {
                return false;
            }
        }
        self.restore_sector(
            device,
            patches[target_index].lba,
            &patches[target_index].original,
        )
    }

    /// Create every missing directory in a bounded UTF-8 path. Existing directories are
    /// accepted, while a regular file in the path is rejected. Each component is committed
    /// transactionally; already-created ancestors remain if a later component fails.
    pub fn create_directories<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<(), Error<D::Error>> {
        self.prepare_mutation(device)?;
        let (components, count) = long_path::<D::Error>(path)?;
        let mut parent = self.root_cluster;
        for component in &components[..count] {
            let name =
                core::str::from_utf8(component.as_slice()).map_err(|_| Error::InvalidPath)?;
            match self.find_entry(device, parent, component) {
                Ok(entry) => {
                    if entry.attributes & 0x10 == 0 {
                        return Err(Error::NotDirectory);
                    }
                    if entry.start_cluster < 2 || entry.start_cluster > self.max_cluster() {
                        return Err(Error::InvalidStartCluster);
                    }
                    parent = entry.start_cluster;
                }
                Err(Error::FileNotFound) => {
                    parent = self.create_directory_in_directory(device, parent, name)?;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn create_directory_in_directory<D: SectorDevice>(
        &self,
        device: &mut D,
        parent: u32,
        name: &str,
    ) -> Result<u32, Error<D::Error>> {
        let alias = match short_name::<D::Error>(name) {
            Ok(alias) => alias,
            Err(_) => self.find_unique_short_alias(device, parent, name.as_bytes())?,
        };
        let lfn_slots = if short_name::<D::Error>(name).is_ok() {
            0
        } else {
            name.encode_utf16().count().div_ceil(13)
        };
        let total_slots = lfn_slots + 1;
        if total_slots > MAX_LONG_CREATE_SLOTS {
            return Err(Error::InvalidPath);
        }
        let needs_growth = match self.find_directory_run(device, parent, total_slots) {
            Ok(_) => false,
            Err(Error::DirectoryFull) => true,
            Err(error) => return Err(error),
        };
        let (parent_chain, parent_count, entries_per_cluster) =
            self.directory_chain(device, parent)?;
        if needs_growth
            && parent_count
                .checked_add(1)
                .and_then(|count| count.checked_mul(entries_per_cluster))
                .map_or(true, |entries| entries > MAX_DIRECTORY_ENTRIES)
        {
            return Err(Error::DirectoryFull);
        }
        let allocated_count = if needs_growth { 2 } else { 1 };
        let free = self.scan_free_clusters(device, allocated_count)?;
        let child_cluster = free.clusters[0];
        let growth_cluster = needs_growth.then_some(free.clusters[1]);
        let parent_tail = parent_chain[parent_count - 1];
        let old_tail = if needs_growth {
            Some((parent_tail, self.fat_entry(device, parent_tail)?))
        } else {
            None
        };
        let fs_info = self.read_valid_fsinfo(device)?;

        self.initialize_directory_cluster(device, child_cluster, parent)?;
        if let Some(cluster) = growth_cluster {
            self.zero_cluster(device, cluster)?;
        }

        for &cluster in &free.clusters[..allocated_count] {
            if let Err(error) = self.set_fat_entry_all(device, cluster, FAT32_EOC) {
                let clean = self.rollback_allocations(
                    device,
                    &free.clusters[..allocated_count],
                    None,
                    false,
                );
                return Err(if clean { error } else { Error::PartialCopy });
            }
        }
        if let Some(cluster) = growth_cluster {
            if let Err(error) = self.set_fat_entry_all(device, parent_tail, cluster) {
                let clean = self.rollback_allocations(
                    device,
                    &free.clusters[..allocated_count],
                    old_tail,
                    true,
                );
                return Err(if clean { error } else { Error::PartialCopy });
            }
        }

        let fs_info_updated = if let Some(snapshot) = fs_info {
            if let Err(error) = self.update_fsinfo(
                device,
                snapshot,
                free.free_count.saturating_sub(allocated_count as u32),
                free.next_free,
            ) {
                let fsinfo_clean = self.restore_fsinfo(device, snapshot);
                let fat_clean = self.rollback_allocations(
                    device,
                    &free.clusters[..allocated_count],
                    old_tail,
                    growth_cluster.is_some(),
                );
                return Err(if fsinfo_clean && fat_clean {
                    error
                } else {
                    Error::PartialCopy
                });
            }
            Some(snapshot)
        } else {
            None
        };

        let (slots, following) = match self.find_directory_run(device, parent, total_slots) {
            Ok(run) => run,
            Err(error) => {
                let fsinfo_clean =
                    fs_info_updated.map_or(true, |snapshot| self.restore_fsinfo(device, snapshot));
                let fat_clean = self.rollback_allocations(
                    device,
                    &free.clusters[..allocated_count],
                    old_tail,
                    growth_cluster.is_some(),
                );
                return Err(if fsinfo_clean && fat_clean {
                    error
                } else {
                    Error::PartialCopy
                });
            }
        };
        let mut records = [[0u8; 32]; MAX_LONG_CREATE_SLOTS];
        for (index, record) in records[..lfn_slots].iter_mut().enumerate() {
            let ordinal = (lfn_slots - index) as u8;
            *record =
                super::super::encode_lfn_entry(name.as_bytes(), &alias, ordinal, lfn_slots as u8);
        }
        let short = &mut records[lfn_slots];
        short[..11].copy_from_slice(&alias);
        short[11] = 0x10;
        short[20..22].copy_from_slice(&((child_cluster >> 16) as u16).to_le_bytes());
        short[26..28].copy_from_slice(&(child_cluster as u16).to_le_bytes());
        match self.write_directory_records(
            device,
            &slots[..total_slots],
            &records[..total_slots],
            following,
            slots[total_slots - 1].lba,
        ) {
            Ok(()) => Ok(child_cluster),
            Err(Error::PartialCopy) => Err(Error::PartialCopy),
            Err(error) => {
                let fsinfo_clean =
                    fs_info_updated.map_or(true, |snapshot| self.restore_fsinfo(device, snapshot));
                let fat_clean = self.rollback_allocations(
                    device,
                    &free.clusters[..allocated_count],
                    old_tail,
                    growth_cluster.is_some(),
                );
                Err(if fsinfo_clean && fat_clean {
                    error
                } else {
                    Error::PartialCopy
                })
            }
        }
    }

    fn initialize_directory_cluster<D: SectorDevice>(
        &self,
        device: &mut D,
        cluster: u32,
        parent: u32,
    ) -> Result<(), Error<D::Error>> {
        for sector_index in 0..self.sectors_per_cluster {
            let lba = self.cluster_sector_lba(cluster, sector_index)?;
            let mut sector = [0u8; SECTOR_SIZE];
            if sector_index == 0 {
                for (offset, alias, target) in [
                    (0usize, b".          " as &[u8; 11], cluster),
                    (
                        32usize,
                        b"..         " as &[u8; 11],
                        if parent == self.root_cluster {
                            0
                        } else {
                            parent
                        },
                    ),
                ] {
                    sector[offset..offset + 11].copy_from_slice(alias);
                    sector[offset + 11] = 0x10;
                    sector[offset + 20..offset + 22]
                        .copy_from_slice(&((target >> 16) as u16).to_le_bytes());
                    sector[offset + 26..offset + 28]
                        .copy_from_slice(&(target as u16).to_le_bytes());
                }
            }
            self.write_absolute(device, lba, &sector)?;
        }
        Ok(())
    }

    fn zero_cluster<D: SectorDevice>(
        &self,
        device: &mut D,
        cluster: u32,
    ) -> Result<(), Error<D::Error>> {
        let zero = [0u8; SECTOR_SIZE];
        for sector_index in 0..self.sectors_per_cluster {
            let lba = self.cluster_sector_lba(cluster, sector_index)?;
            self.write_absolute(device, lba, &zero)?;
        }
        Ok(())
    }

    /// Exclusively create an empty regular file in the root or an existing directory.
    /// Long names use standard VFAT records and a collision-free 8.3 alias.
    pub fn create_file<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<(), Error<D::Error>> {
        self.prepare_mutation(device)?;
        let (components, count) = long_path::<D::Error>(path)?;
        let (parent_path, name) = path.rsplit_once('/').unwrap_or(("", path));
        let parent = self.resolve_directory(device, parent_path)?;
        match self.find_entry(device, parent, &components[count - 1]) {
            Ok(entry) => {
                return Err(if entry.attributes & 0x10 != 0 {
                    Error::IsDirectory
                } else {
                    Error::FileExists
                });
            }
            Err(Error::FileNotFound) => {}
            Err(error) => return Err(error),
        }
        let alias = match short_name::<D::Error>(name) {
            Ok(alias) => alias,
            Err(_) => self.find_unique_short_alias(device, parent, name.as_bytes())?,
        };
        let lfn_slots = if short_name::<D::Error>(name).is_ok() {
            0
        } else {
            name.encode_utf16().count().div_ceil(13)
        };
        let total_slots = lfn_slots + 1;
        if total_slots > MAX_LONG_CREATE_SLOTS {
            return Err(Error::InvalidPath);
        }
        let (slots, following) = self.find_directory_run(device, parent, total_slots)?;
        let mut records = [[0u8; 32]; MAX_LONG_CREATE_SLOTS];
        for (index, record) in records[..lfn_slots].iter_mut().enumerate() {
            let ordinal = (lfn_slots - index) as u8;
            *record =
                super::super::encode_lfn_entry(name.as_bytes(), &alias, ordinal, lfn_slots as u8);
        }
        let short = &mut records[lfn_slots];
        short[..11].copy_from_slice(&alias);
        short[11] = 0x20;
        self.write_directory_records(
            device,
            &slots[..total_slots],
            &records[..total_slots],
            following,
            slots[total_slots - 1].lba,
        )
    }

    /// Write at an existing file offset, allowing overwrite or contiguous extension.
    /// Writes are capped at 4 KiB per call and 61,440 bytes per file; gaps are rejected.
    pub fn write_file_at<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
        offset: usize,
        input: &[u8],
    ) -> Result<usize, Error<D::Error>> {
        self.prepare_mutation(device)?;
        if input.len() > MAX_WRITE_BYTES {
            return Err(Error::WriteTooLarge);
        }
        let entry = self.resolve_path(device, path)?;
        if entry.attributes & 0x10 != 0 {
            return Err(Error::IsDirectory);
        }
        if entry.attributes & 0x1f != 0 {
            return Err(Error::ReadOnly);
        }
        let old_size = usize::try_from(entry.size).map_err(|_| Error::FileTooLarge)?;
        if old_size > MAX_FILE_BYTES {
            return Err(Error::FileTooLarge);
        }
        if offset > old_size {
            return Err(Error::InvalidOffset);
        }
        if input.is_empty() {
            return Ok(0);
        }
        let end = offset.checked_add(input.len()).ok_or(Error::FileTooLarge)?;
        if end > MAX_FILE_BYTES {
            return Err(Error::FileTooLarge);
        }
        let new_size = old_size.max(end);
        let cluster_bytes = usize::try_from(
            self.sectors_per_cluster
                .checked_mul(SECTOR_SIZE as u32)
                .ok_or(Error::InvalidGeometry)?,
        )
        .map_err(|_| Error::InvalidGeometry)?;
        let needed_clusters = new_size
            .checked_add(cluster_bytes - 1)
            .ok_or(Error::FileTooLarge)?
            / cluster_bytes;
        let old_needed_clusters = old_size
            .checked_add(cluster_bytes - 1)
            .ok_or(Error::FileTooLarge)?
            / cluster_bytes;
        if needed_clusters > MAX_FILE_CLUSTERS {
            return Err(Error::FileTooLarge);
        }
        let (mut chain, chain_count) = self.read_complete_file_chain(device, entry)?;
        if chain_count < old_needed_clusters {
            return Err(Error::ChainTooShort);
        }
        if chain_count < needed_clusters {
            let requested = needed_clusters - chain_count;
            let free = self.scan_free_clusters(device, requested)?;
            chain[chain_count..needed_clusters].copy_from_slice(&free.clusters[..requested]);
            let old_tail = if chain_count == 0 {
                None
            } else {
                Some((
                    chain[chain_count - 1],
                    self.fat_entry(device, chain[chain_count - 1])?,
                ))
            };
            let fs_info = self.read_valid_fsinfo(device)?;
            let (lbas, original_sectors, sector_count) = self.snapshot_file_range(
                device,
                &chain[..needed_clusters],
                cluster_bytes,
                offset,
                input.len(),
            )?;
            if let Err(error) =
                self.write_file_range(device, &lbas, &original_sectors, offset, input)
            {
                return Err(error);
            }
            let mut linked = false;
            // Build from the new chain's tail. Each durable prefix is either free
            // or already EOC-terminated, so a crash cannot leave an allocated
            // cluster pointing at a still-free successor.
            for index in (0..requested).rev() {
                let value = if index + 1 < requested {
                    free.clusters[index + 1]
                } else {
                    FAT32_EOC
                };
                if let Err(error) = self.set_fat_entry_all(device, free.clusters[index], value) {
                    let clean = self.rollback_allocations(
                        device,
                        &free.clusters[..requested],
                        old_tail,
                        false,
                    );
                    let data_clean = self.restore_data_sectors(
                        device,
                        &lbas[..sector_count],
                        &original_sectors[..sector_count],
                    );
                    return Err(if clean && data_clean {
                        error
                    } else {
                        Error::PartialCopy
                    });
                }
            }
            if let Some((tail, _)) = old_tail {
                if let Err(error) = self.set_fat_entry_all(device, tail, free.clusters[0]) {
                    let clean = self.rollback_allocations(
                        device,
                        &free.clusters[..requested],
                        old_tail,
                        true,
                    );
                    let data_clean = self.restore_data_sectors(
                        device,
                        &lbas[..sector_count],
                        &original_sectors[..sector_count],
                    );
                    return Err(if clean && data_clean {
                        error
                    } else {
                        Error::PartialCopy
                    });
                }
                linked = true;
            }
            if let Some(snapshot) = fs_info {
                let remaining = free.free_count.saturating_sub(requested as u32);
                if let Err(error) = self.update_fsinfo(device, snapshot, remaining, free.next_free)
                {
                    let fsinfo_clean = self.restore_fsinfo(device, snapshot);
                    let fat_clean = self.rollback_allocations(
                        device,
                        &free.clusters[..requested],
                        old_tail,
                        linked,
                    );
                    let data_clean = self.restore_data_sectors(
                        device,
                        &lbas[..sector_count],
                        &original_sectors[..sector_count],
                    );
                    return Err(if fsinfo_clean && fat_clean && data_clean {
                        error
                    } else {
                        Error::PartialCopy
                    });
                }
            }
            if new_size != old_size || entry.start_cluster == 0 {
                let new_start = if entry.start_cluster == 0 {
                    free.clusters[0]
                } else {
                    entry.start_cluster
                };
                if let Err(error) =
                    self.publish_file_metadata(device, entry, new_start, new_size as u32)
                {
                    let published_state_restored = self.directory_entry_is_original(device, entry);
                    if !published_state_restored {
                        return Err(Error::PartialCopy);
                    }
                    let fsinfo_clean =
                        fs_info.map_or(true, |snapshot| self.restore_fsinfo(device, snapshot));
                    let fat_clean = self.rollback_allocations(
                        device,
                        &free.clusters[..requested],
                        old_tail,
                        linked,
                    );
                    let data_clean = self.restore_data_sectors(
                        device,
                        &lbas[..sector_count],
                        &original_sectors[..sector_count],
                    );
                    return Err(if fsinfo_clean && fat_clean && data_clean {
                        error
                    } else {
                        Error::PartialCopy
                    });
                }
            }
            return Ok(input.len());
        }

        let (lbas, original_sectors, sector_count) = self.snapshot_file_range(
            device,
            &chain[..chain_count],
            cluster_bytes,
            offset,
            input.len(),
        )?;
        self.write_file_range(device, &lbas, &original_sectors, offset, input)?;
        if new_size != old_size {
            if let Err(error) =
                self.publish_file_metadata(device, entry, entry.start_cluster, new_size as u32)
            {
                if self.directory_entry_is_original(device, entry) {
                    return Err(
                        if self.restore_data_sectors(
                            device,
                            &lbas[..sector_count],
                            &original_sectors[..sector_count],
                        ) {
                            error
                        } else {
                            Error::PartialCopy
                        },
                    );
                }
                return Err(Error::PartialCopy);
            }
        }
        Ok(input.len())
    }

    fn read_complete_file_chain<D: SectorDevice>(
        &self,
        device: &mut D,
        entry: Entry,
    ) -> Result<([u32; MAX_FILE_CLUSTERS], usize), Error<D::Error>> {
        let mut chain = [0u32; MAX_FILE_CLUSTERS];
        if entry.start_cluster == 0 {
            if entry.size != 0 {
                return Err(Error::InvalidStartCluster);
            }
            return Ok((chain, 0));
        }
        let mut current = entry.start_cluster;
        for index in 0..MAX_FILE_CLUSTERS {
            if current < 2 || current > self.max_cluster() {
                return Err(Error::ClusterOutOfRange);
            }
            if chain[..index].contains(&current) {
                return Err(Error::ClusterLoop);
            }
            chain[index] = current;
            let next = self.fat_entry(device, current)?;
            if next >= FAT32_EOC_MIN {
                return Ok((chain, index + 1));
            }
            self.validate_next_cluster(next, &chain[..=index])?;
            current = next;
        }
        Err(Error::FileTooLarge)
    }

    fn find_entry_for_unlink<D: SectorDevice>(
        &self,
        device: &mut D,
        directory: u32,
        component: &LongPathComponent,
    ) -> Result<(Entry, [DirectorySlot; MAX_LONG_CREATE_SLOTS], usize), Error<D::Error>> {
        let wanted_short = short_name::<D::Error>(
            core::str::from_utf8(component.as_slice()).map_err(|_| Error::InvalidPath)?,
        )
        .ok();
        let mut lfn_slots = [DirectorySlot::EMPTY; MAX_LONG_CREATE_SLOTS];
        let mut lfn_count = 0usize;
        let mut matched_lfn_count = 0usize;
        let mut found = None;
        self.scan_directory(device, directory, |record, state, lba, offset| {
            if record[11] == 0x0f {
                if record[0] == 0xe5 {
                    state.reset();
                    lfn_count = 0;
                    return Ok(false);
                }
                if record[0] & 0x40 != 0 {
                    lfn_count = 0;
                }
                if lfn_count < lfn_slots.len() {
                    lfn_slots[lfn_count] = DirectorySlot { lba, offset };
                    lfn_count += 1;
                } else {
                    lfn_count = 0;
                }
                state.push(record);
                return Ok(false);
            }
            let alias: [u8; 11] = record[..11]
                .try_into()
                .map_err(|_| Error::InvalidGeometry)?;
            let decoded = state.decode(&alias);
            state.reset();
            if record[0] == 0xe5 || record[11] & 0x08 != 0 {
                lfn_count = 0;
                return Ok(false);
            }
            let short_matches = wanted_short.is_some_and(|short| short == alias);
            let long_matches = decoded.is_some_and(|(name, length)| {
                unicode_case_eq(&name[..length], component.as_slice())
            });
            if short_matches || long_matches {
                let high = read_u16(record, 20);
                if high & 0xf000 != 0 {
                    return Err(Error::InvalidStartCluster);
                }
                found = Some(Entry {
                    start_cluster: (u32::from(high) << 16) | u32::from(read_u16(record, 26)),
                    size: read_u32(record, 28),
                    attributes: record[11],
                    short_name: alias,
                    parent_cluster: directory,
                    directory_lba: lba,
                    directory_offset: offset,
                });
                matched_lfn_count = if decoded.is_some() { lfn_count } else { 0 };
                return Ok(true);
            }
            lfn_count = 0;
            Ok(false)
        })?;
        found
            .map(|entry| (entry, lfn_slots, matched_lfn_count))
            .ok_or(Error::FileNotFound)
    }

    fn ensure_unlink_references<D: SectorDevice>(
        &self,
        device: &mut D,
        target: Entry,
        chain: &[u32],
    ) -> Result<(), Error<D::Error>> {
        self.ensure_fat_chain_unreferenced(device, chain)?;

        let mut directories = [0u32; MAX_UNLINK_DIRECTORIES];
        directories[0] = self.root_cluster;
        let mut directory_count = 1usize;
        let mut directory_clusters = [0u32; MAX_UNLINK_DIRECTORY_CLUSTERS];
        let mut directory_cluster_count = 0usize;
        let mut scanned_entries = 0usize;
        let mut target_matches = 0usize;
        let mut directory_index = 0usize;
        while directory_index < directory_count {
            let directory_start = directories[directory_index];
            directory_index += 1;
            let mut current = directory_start;
            let mut local_chain = [0u32; MAX_DIRECTORY_CLUSTERS];
            let mut local_count = 0usize;
            let mut end_seen = false;
            loop {
                if current < 2 || current > self.max_cluster() {
                    return Err(Error::ClusterOutOfRange);
                }
                if local_chain[..local_count].contains(&current) {
                    return Err(Error::ClusterLoop);
                }
                if local_count == local_chain.len() {
                    return Err(Error::DirectoryTooLarge);
                }
                if chain.contains(&current)
                    || directory_clusters[..directory_cluster_count].contains(&current)
                {
                    return Err(Error::CrossLinked);
                }
                if directory_cluster_count == directory_clusters.len() {
                    return Err(Error::DirectoryTooLarge);
                }
                local_chain[local_count] = current;
                local_count += 1;
                directory_clusters[directory_cluster_count] = current;
                directory_cluster_count += 1;

                for sector_index in 0..self.sectors_per_cluster {
                    let lba = self.cluster_sector_lba(current, sector_index)?;
                    let mut sector = [0u8; SECTOR_SIZE];
                    self.read_absolute(device, lba, &mut sector)?;
                    for (slot, record) in sector.chunks_exact(32).enumerate() {
                        if record[0] == 0 {
                            end_seen = true;
                            continue;
                        }
                        if end_seen {
                            continue;
                        }
                        if scanned_entries == MAX_UNLINK_SCAN_ENTRIES {
                            return Err(Error::DirectoryTooLarge);
                        }
                        scanned_entries += 1;
                        if record[0] == 0xe5 || record[11] == 0x0f || record[11] & 0x08 != 0 {
                            continue;
                        }
                        let offset =
                            u16::try_from(slot * 32).map_err(|_| Error::InvalidGeometry)?;
                        let at_target =
                            lba == target.directory_lba && offset == target.directory_offset;
                        let alias = &record[..11];
                        if directory_start == target.parent_cluster && alias == target.short_name {
                            if !at_target {
                                return Err(Error::FileExists);
                            }
                            target_matches += 1;
                        }
                        if at_target {
                            let high = read_u16(record, 20);
                            let start_cluster =
                                (u32::from(high & 0x0fff) << 16) | u32::from(read_u16(record, 26));
                            if directory_start != target.parent_cluster
                                || alias != target.short_name
                                || record[11] != target.attributes
                                || high & 0xf000 != 0
                                || start_cluster != target.start_cluster
                                || read_u32(record, 28) != target.size
                            {
                                return Err(Error::UnsupportedOperation);
                            }
                        }
                        let high = read_u16(record, 20);
                        if high & 0xf000 != 0 {
                            return Err(Error::InvalidStartCluster);
                        }
                        let start_cluster =
                            (u32::from(high) << 16) | u32::from(read_u16(record, 26));
                        if start_cluster != 0 && chain.contains(&start_cluster) && !at_target {
                            return Err(Error::CrossLinked);
                        }
                        let dot_entry = alias == b".          " || alias == b"..         ";
                        if at_target || dot_entry {
                            continue;
                        }
                        if record[11] & 0x10 != 0 {
                            if start_cluster < 2 || start_cluster > self.max_cluster() {
                                return Err(Error::InvalidStartCluster);
                            }
                            if directories[..directory_count].contains(&start_cluster) {
                                return Err(Error::CrossLinked);
                            }
                            if directory_count == directories.len() {
                                return Err(Error::DirectoryTooLarge);
                            }
                            directories[directory_count] = start_cluster;
                            directory_count += 1;
                        } else if start_cluster != 0 && start_cluster > self.max_cluster() {
                            return Err(Error::InvalidStartCluster);
                        }
                    }
                }

                let next = self.fat_entry(device, current)?;
                if next >= FAT32_EOC_MIN {
                    break;
                }
                self.validate_next_cluster(next, &local_chain[..local_count])?;
                current = next;
            }
        }
        if target_matches != 1 {
            return Err(if target_matches == 0 {
                Error::FileNotFound
            } else {
                Error::FileExists
            });
        }
        Ok(())
    }

    fn validate_empty_directory<D: SectorDevice>(
        &self,
        device: &mut D,
        entry: Entry,
        chain: &[u32],
    ) -> Result<(), Error<D::Error>> {
        if chain.is_empty() {
            return Err(Error::InvalidStartCluster);
        }
        let expected_parent = if entry.parent_cluster == self.root_cluster {
            0
        } else {
            entry.parent_cluster
        };
        let mut expected_dot = 0usize;
        let mut ordinal = 0usize;
        let mut end_seen = false;
        for &cluster in chain {
            for sector_index in 0..self.sectors_per_cluster {
                let lba = self.cluster_sector_lba(cluster, sector_index)?;
                let mut sector = [0u8; SECTOR_SIZE];
                self.read_absolute(device, lba, &mut sector)?;
                for record in sector.chunks_exact(32) {
                    if end_seen {
                        continue;
                    }
                    if record[0] == 0 {
                        end_seen = true;
                        if expected_dot != 2 {
                            return Err(Error::UnsupportedOperation);
                        }
                        continue;
                    }
                    if ordinal >= MAX_DIRECTORY_ENTRIES {
                        return Err(Error::DirectoryTooLarge);
                    }
                    ordinal += 1;
                    if record[0] == 0xe5 {
                        if expected_dot < 2 {
                            return Err(Error::UnsupportedOperation);
                        }
                        continue;
                    }
                    if record[11] == 0x0f {
                        return Err(Error::DirectoryNotEmpty);
                    }
                    if expected_dot == 0 {
                        if ordinal != 1
                            || record[..11] != *b".          "
                            || record[11] != 0x10
                            || read_u16(record, 20) & 0xf000 != 0
                            || read_u32(record, 28) != 0
                            || ((u32::from(read_u16(record, 20)) << 16)
                                | u32::from(read_u16(record, 26)))
                                != entry.start_cluster
                        {
                            return Err(Error::UnsupportedOperation);
                        }
                        expected_dot = 1;
                    } else if expected_dot == 1 {
                        let parent_cluster = (u32::from(read_u16(record, 20)) << 16)
                            | u32::from(read_u16(record, 26));
                        let parent_matches = parent_cluster == expected_parent
                            || (entry.parent_cluster == self.root_cluster
                                && parent_cluster == self.root_cluster);
                        if ordinal != 2
                            || record[..11] != *b"..         "
                            || record[11] != 0x10
                            || read_u16(record, 20) & 0xf000 != 0
                            || read_u32(record, 28) != 0
                            || !parent_matches
                        {
                            return Err(Error::UnsupportedOperation);
                        }
                        expected_dot = 2;
                    } else if record[..11] == *b".          " || record[..11] == *b"..         " {
                        return Err(Error::UnsupportedOperation);
                    } else {
                        return Err(Error::DirectoryNotEmpty);
                    }
                }
            }
        }
        if expected_dot != 2 {
            return Err(Error::UnsupportedOperation);
        }
        Ok(())
    }

    fn ensure_fat_chain_unreferenced<D: SectorDevice>(
        &self,
        device: &mut D,
        chain: &[u32],
    ) -> Result<(), Error<D::Error>> {
        for sector_index in 0..self.sectors_per_fat {
            let relative = self
                .fat_start
                .checked_add(sector_index)
                .ok_or(Error::InvalidGeometry)?;
            let mut first = [0u8; SECTOR_SIZE];
            self.read_absolute(device, self.absolute_lba(relative)?, &mut first)?;
            let mut second = [0u8; SECTOR_SIZE];
            if self.fat_count == 2 {
                let mirror_relative = self
                    .fat_start
                    .checked_add(self.sectors_per_fat)
                    .and_then(|value| value.checked_add(sector_index))
                    .ok_or(Error::InvalidGeometry)?;
                self.read_absolute(device, self.absolute_lba(mirror_relative)?, &mut second)?;
            }
            for index in 0..SECTOR_SIZE / 4 {
                let source = sector_index
                    .checked_mul((SECTOR_SIZE / 4) as u32)
                    .and_then(|value| value.checked_add(index as u32))
                    .ok_or(Error::InvalidFatTable)?;
                if source < 2 || source > self.max_cluster() || chain.contains(&source) {
                    continue;
                }
                let offset = index * 4;
                let first_next = read_u32(&first, offset) & FAT32_ENTRY_MASK;
                let second_next = if self.fat_count == 2 {
                    read_u32(&second, offset) & FAT32_ENTRY_MASK
                } else {
                    first_next
                };
                if chain.contains(&first_next) || chain.contains(&second_next) {
                    return Err(Error::CrossLinked);
                }
            }
        }
        Ok(())
    }

    fn mark_entry_deleted<D: SectorDevice>(
        &self,
        device: &mut D,
        entry: Entry,
        lfn_slots: &[DirectorySlot],
    ) -> Result<([DirectoryPatch; MAX_DIRECTORY_PATCHES], usize), Error<D::Error>> {
        let mut patches = [DirectoryPatch::EMPTY; MAX_DIRECTORY_PATCHES];
        let mut patch_count = 0usize;
        for (slot, is_short) in
            lfn_slots
                .iter()
                .copied()
                .map(|slot| (slot, false))
                .chain(core::iter::once((
                    DirectorySlot {
                        lba: entry.directory_lba,
                        offset: entry.directory_offset,
                    },
                    true,
                )))
        {
            let offset = usize::from(slot.offset);
            if offset > SECTOR_SIZE - 32 || offset % 32 != 0 {
                return Err(Error::InvalidGeometry);
            }
            let patch_index =
                self.stage_directory_patch(device, &mut patches, &mut patch_count, slot)?;
            let record = &patches[patch_index].updated[offset..offset + 32];
            if record[0] == 0 || record[0] == 0xe5 {
                return Err(Error::UnsupportedOperation);
            }
            if is_short {
                let cluster =
                    (u32::from(read_u16(record, 20)) << 16) | u32::from(read_u16(record, 26));
                if record[11] != entry.attributes
                    || record[..11] != entry.short_name
                    || cluster != entry.start_cluster
                    || read_u32(record, 28) != entry.size
                {
                    return Err(Error::UnsupportedOperation);
                }
            } else if record[11] != 0x0f {
                return Err(Error::UnsupportedOperation);
            }
            patches[patch_index].updated[offset] = 0xe5;
        }

        let mut order = [0usize; MAX_DIRECTORY_PATCHES];
        let mut order_count = 0usize;
        for index in 0..patch_count {
            if patches[index].lba != entry.directory_lba {
                order[order_count] = index;
                order_count += 1;
            }
        }
        let short_index = patches[..patch_count]
            .iter()
            .position(|patch| patch.lba == entry.directory_lba)
            .ok_or(Error::InvalidGeometry)?;
        order[order_count] = short_index;
        order_count += 1;
        let mut attempted = [0usize; MAX_DIRECTORY_PATCHES];
        let mut attempted_count = 0usize;
        for &index in &order[..order_count] {
            attempted[attempted_count] = index;
            attempted_count += 1;
            if let Err(error) =
                self.write_absolute(device, patches[index].lba, &patches[index].updated)
            {
                let restored =
                    self.restore_directory_patches(device, &patches, &attempted[..attempted_count]);
                return Err(if restored { error } else { Error::PartialCopy });
            }
        }
        Ok((patches, patch_count))
    }

    fn rollback_unlink<D: SectorDevice>(
        &self,
        device: &mut D,
        chain: &[u32],
        old_values: &[u32],
        directory: &[DirectoryPatch; MAX_DIRECTORY_PATCHES],
        directory_count: usize,
        fs_info: Option<FsInfoSnapshot>,
        restore_fsinfo: bool,
        error: Error<D::Error>,
    ) -> Error<D::Error> {
        let fsinfo_restored = if restore_fsinfo {
            fs_info.map_or(true, |snapshot| self.restore_fsinfo(device, snapshot))
        } else {
            true
        };
        let chain_restored = self.restore_file_chain(device, chain, old_values);
        let mut attempted = [0usize; MAX_DIRECTORY_PATCHES];
        for (index, target) in attempted[..directory_count].iter_mut().enumerate() {
            *target = index;
        }
        let directory_restored = fsinfo_restored
            && chain_restored
            && self.restore_directory_patches(device, directory, &attempted[..directory_count]);
        if fsinfo_restored && chain_restored && directory_restored {
            error
        } else {
            Error::PartialCopy
        }
    }

    fn restore_file_chain<D: SectorDevice>(
        &self,
        device: &mut D,
        chain: &[u32],
        old_values: &[u32],
    ) -> bool {
        if chain.len() != old_values.len() {
            return false;
        }
        let mut restored = true;
        for index in (0..chain.len()).rev() {
            let _ = self.set_fat_entry_all(device, chain[index], old_values[index]);
            restored &= self.fat_entry(device, chain[index]).ok() == Some(old_values[index]);
        }
        restored
    }

    fn find_unique_short_alias<D: SectorDevice>(
        &self,
        device: &mut D,
        directory: u32,
        long_name: &[u8],
    ) -> Result<[u8; 11], Error<D::Error>> {
        let mut used = [false; MAX_DIRECTORY_ENTRIES + 2];
        self.scan_directory(device, directory, |entry, state, _, _| {
            if entry[11] == 0x0f {
                state.push(entry);
                return Ok(false);
            }
            if entry[0] == 0xe5 {
                state.reset();
                return Ok(false);
            }
            let alias: [u8; 11] = entry[..11].try_into().map_err(|_| Error::InvalidGeometry)?;
            super::super::mark_short_alias_suffix(long_name, &alias, &mut used);
            if entry[11] & 0x08 == 0 {
                if let Some((decoded, length)) = state.decode(&alias) {
                    if let Ok(decoded) = core::str::from_utf8(&decoded[..length]) {
                        if let Ok(short) = short_name::<D::Error>(decoded) {
                            super::super::mark_short_alias_suffix(long_name, &short, &mut used);
                        }
                    }
                }
            }
            state.reset();
            Ok(false)
        })?;
        for suffix in 1..=MAX_DIRECTORY_ENTRIES + 1 {
            if !used[suffix] {
                return Ok(super::super::short_alias_for_lfn_name(long_name, suffix));
            }
        }
        Err(Error::FileExists)
    }

    fn directory_chain<D: SectorDevice>(
        &self,
        device: &mut D,
        start_cluster: u32,
    ) -> Result<([u32; MAX_DIRECTORY_CLUSTERS], usize, usize), Error<D::Error>> {
        let mut chain = [0u32; MAX_DIRECTORY_CLUSTERS];
        let entries_per_cluster = usize::try_from(
            self.sectors_per_cluster
                .checked_mul((SECTOR_SIZE / 32) as u32)
                .ok_or(Error::InvalidGeometry)?,
        )
        .map_err(|_| Error::InvalidGeometry)?;
        let mut count = 0usize;
        let mut current = start_cluster;
        loop {
            if current < 2 || current > self.max_cluster() {
                return Err(Error::ClusterOutOfRange);
            }
            if chain[..count].contains(&current) {
                return Err(Error::ClusterLoop);
            }
            if count == chain.len() {
                return Err(Error::DirectoryTooLarge);
            }
            chain[count] = current;
            count += 1;
            let next = self.fat_entry(device, current)?;
            if next >= FAT32_EOC_MIN {
                break;
            }
            self.validate_next_cluster(next, &chain[..count])?;
            current = next;
        }
        let total_entries = count
            .checked_mul(entries_per_cluster)
            .ok_or(Error::DirectoryTooLarge)?;
        if total_entries > MAX_DIRECTORY_ENTRIES {
            return Err(Error::DirectoryTooLarge);
        }
        Ok((chain, count, entries_per_cluster))
    }

    fn slot_for_ordinal<E>(
        &self,
        chain: &[u32; MAX_DIRECTORY_CLUSTERS],
        entries_per_cluster: usize,
        ordinal: usize,
    ) -> Result<DirectorySlot, Error<E>> {
        let cluster_index = ordinal / entries_per_cluster;
        let within_cluster = ordinal % entries_per_cluster;
        let sector_index = within_cluster / (SECTOR_SIZE / 32);
        let offset = (within_cluster % (SECTOR_SIZE / 32)) * 32;
        let cluster = *chain.get(cluster_index).ok_or(Error::DirectoryFull)?;
        Ok(DirectorySlot {
            lba: self.cluster_sector_lba(cluster, sector_index as u32)?,
            offset: u16::try_from(offset).map_err(|_| Error::InvalidGeometry)?,
        })
    }

    fn find_directory_run<D: SectorDevice>(
        &self,
        device: &mut D,
        directory: u32,
        needed: usize,
    ) -> Result<
        (
            [DirectorySlot; MAX_LONG_CREATE_SLOTS],
            Option<DirectorySlot>,
        ),
        Error<D::Error>,
    > {
        let (chain, chain_count, entries_per_cluster) = self.directory_chain(device, directory)?;
        let total_entries = chain_count * entries_per_cluster;
        let mut end_seen = false;
        let mut run_start = 0usize;
        let mut run_len = 0usize;
        let mut run_contains_end = false;
        for ordinal in 0..total_entries {
            let slot = self.slot_for_ordinal::<D::Error>(&chain, entries_per_cluster, ordinal)?;
            let mut sector = [0u8; SECTOR_SIZE];
            self.read_absolute(device, slot.lba, &mut sector)?;
            let offset = usize::from(slot.offset);
            let first = sector[offset];
            if first == 0 {
                end_seen = true;
            }
            if end_seen || first == 0xe5 {
                if run_len == 0 {
                    run_start = ordinal;
                    run_contains_end = false;
                }
                run_len += 1;
                run_contains_end |= first == 0;
                if run_len == needed {
                    let mut slots = [DirectorySlot::EMPTY; MAX_LONG_CREATE_SLOTS];
                    for (index, target) in slots[..needed].iter_mut().enumerate() {
                        *target = self.slot_for_ordinal::<D::Error>(
                            &chain,
                            entries_per_cluster,
                            run_start + index,
                        )?;
                    }
                    let following = if run_contains_end && run_start + needed < total_entries {
                        Some(self.slot_for_ordinal::<D::Error>(
                            &chain,
                            entries_per_cluster,
                            run_start + needed,
                        )?)
                    } else {
                        None
                    };
                    return Ok((slots, following));
                }
            } else {
                run_len = 0;
                run_contains_end = false;
            }
        }
        Err(Error::DirectoryFull)
    }

    fn stage_directory_patch<const PATCH_CAPACITY: usize, D: SectorDevice>(
        &self,
        device: &mut D,
        patches: &mut [DirectoryPatch; PATCH_CAPACITY],
        patch_count: &mut usize,
        slot: DirectorySlot,
    ) -> Result<usize, Error<D::Error>> {
        let offset = usize::from(slot.offset);
        if offset > SECTOR_SIZE - 32 || offset % 32 != 0 {
            return Err(Error::InvalidGeometry);
        }
        if let Some(index) = patches[..*patch_count]
            .iter()
            .position(|patch| patch.lba == slot.lba)
        {
            return Ok(index);
        }
        if *patch_count == patches.len() {
            return Err(Error::DirectoryTooLarge);
        }
        let mut original = [0u8; SECTOR_SIZE];
        self.read_absolute(device, slot.lba, &mut original)?;
        let index = *patch_count;
        patches[index] = DirectoryPatch {
            lba: slot.lba,
            original,
            updated: original,
        };
        *patch_count += 1;
        Ok(index)
    }

    fn write_directory_records<D: SectorDevice>(
        &self,
        device: &mut D,
        slots: &[DirectorySlot],
        records: &[[u8; 32]],
        following: Option<DirectorySlot>,
        alias_lba: u32,
    ) -> Result<(), Error<D::Error>> {
        if slots.len() != records.len() || slots.is_empty() {
            return Err(Error::InvalidGeometry);
        }
        let mut patches = [DirectoryPatch::EMPTY; MAX_DIRECTORY_PATCHES];
        let mut patch_count = 0usize;
        for (slot, record) in slots.iter().zip(records) {
            let patch_index =
                self.stage_directory_patch(device, &mut patches, &mut patch_count, *slot)?;
            let offset = usize::from(slot.offset);
            let original_first = patches[patch_index].updated[offset];
            if original_first != 0 && original_first != 0xe5 {
                return Err(Error::FileExists);
            }
            patches[patch_index].updated[offset..offset + 32].copy_from_slice(record);
        }
        if let Some(slot) = following {
            let patch_index =
                self.stage_directory_patch(device, &mut patches, &mut patch_count, slot)?;
            patches[patch_index].updated[usize::from(slot.offset)] = 0;
        }
        let mut order = [0usize; MAX_DIRECTORY_PATCHES];
        let mut order_count = 0usize;
        for index in 0..patch_count {
            if patches[index].lba != alias_lba {
                order[order_count] = index;
                order_count += 1;
            }
        }
        let alias_index = patches[..patch_count]
            .iter()
            .position(|patch| patch.lba == alias_lba)
            .ok_or(Error::InvalidGeometry)?;
        order[order_count] = alias_index;
        order_count += 1;
        let mut attempted = [0usize; MAX_DIRECTORY_PATCHES];
        let mut attempted_count = 0usize;
        for &index in &order[..order_count] {
            attempted[attempted_count] = index;
            attempted_count += 1;
            if let Err(error) =
                self.write_absolute(device, patches[index].lba, &patches[index].updated)
            {
                let restored =
                    self.restore_directory_patches(device, &patches, &attempted[..attempted_count]);
                return Err(if restored { error } else { Error::PartialCopy });
            }
        }
        Ok(())
    }

    fn restore_directory_patches<D: SectorDevice>(
        &self,
        device: &mut D,
        patches: &[DirectoryPatch; MAX_DIRECTORY_PATCHES],
        attempted: &[usize],
    ) -> bool {
        let mut restored = true;
        for &index in attempted.iter().rev() {
            restored &= self.restore_sector(device, patches[index].lba, &patches[index].original);
        }
        restored
    }

    fn scan_free_clusters<D: SectorDevice>(
        &self,
        device: &mut D,
        needed: usize,
    ) -> Result<FreeClusterScan, Error<D::Error>> {
        if needed == 0 || needed > MAX_FILE_CLUSTERS {
            return Err(Error::InvalidGeometry);
        }
        let mut result = FreeClusterScan {
            clusters: [0; MAX_FILE_CLUSTERS],
            count: 0,
            free_count: 0,
            next_free: FAT32_FSINFO_UNKNOWN,
        };
        for sector_index in 0..self.sectors_per_fat {
            let relative0 = self
                .fat_start
                .checked_add(sector_index)
                .ok_or(Error::InvalidGeometry)?;
            let lba0 = self.absolute_lba(relative0)?;
            let mut first = [0u8; SECTOR_SIZE];
            self.read_absolute(device, lba0, &mut first)?;
            let mut second = [0u8; SECTOR_SIZE];
            if self.fat_count == 2 {
                let relative1 = self
                    .fat_start
                    .checked_add(self.sectors_per_fat)
                    .and_then(|value| value.checked_add(sector_index))
                    .ok_or(Error::InvalidGeometry)?;
                self.read_absolute(device, self.absolute_lba(relative1)?, &mut second)?;
            }
            for index in 0..SECTOR_SIZE / 4 {
                let cluster = sector_index
                    .checked_mul((SECTOR_SIZE / 4) as u32)
                    .and_then(|value| value.checked_add(index as u32))
                    .ok_or(Error::InvalidFatTable)?;
                if cluster < 2 || cluster > self.max_cluster() {
                    continue;
                }
                let offset = index * 4;
                let value0 = read_u32(&first, offset) & FAT32_ENTRY_MASK;
                let value1 = if self.fat_count == 2 {
                    read_u32(&second, offset) & FAT32_ENTRY_MASK
                } else {
                    value0
                };
                if value0 != value1 {
                    return Err(Error::InvalidFatTable);
                }
                if value0 == 0 {
                    result.free_count = result
                        .free_count
                        .checked_add(1)
                        .ok_or(Error::InvalidGeometry)?;
                    if result.count < needed {
                        result.clusters[result.count] = cluster;
                        result.count += 1;
                    } else if result.next_free == FAT32_FSINFO_UNKNOWN {
                        result.next_free = cluster;
                    }
                }
            }
        }
        if result.count < needed {
            return Err(Error::NoSpace);
        }
        Ok(result)
    }

    fn set_fat_entry_all<D: SectorDevice>(
        &self,
        device: &mut D,
        cluster: u32,
        value: u32,
    ) -> Result<(), Error<D::Error>> {
        if cluster < 2 || cluster > self.max_cluster() || value & !FAT32_ENTRY_MASK != 0 {
            return Err(Error::ClusterOutOfRange);
        }
        if self.journal.is_some() {
            self.replay_fat32_journal(device)?;
        }
        let byte_offset = cluster.checked_mul(4).ok_or(Error::InvalidFatTable)?;
        let sector_index = byte_offset / SECTOR_SIZE as u32;
        if sector_index >= self.sectors_per_fat {
            return Err(Error::InvalidFatTable);
        }
        let entry_offset = (byte_offset % SECTOR_SIZE as u32) as usize;
        let mut originals = [[0u8; SECTOR_SIZE]; 2];
        let mut updates = [[0u8; SECTOR_SIZE]; 2];
        let mut values = [0u32; 2];
        for copy in 0..self.fat_count as usize {
            let relative = self
                .fat_start
                .checked_add(
                    (copy as u32)
                        .checked_mul(self.sectors_per_fat)
                        .ok_or(Error::InvalidGeometry)?,
                )
                .and_then(|base| base.checked_add(sector_index))
                .ok_or(Error::InvalidGeometry)?;
            let lba = self.absolute_lba(relative)?;
            self.read_absolute(device, lba, &mut originals[copy])?;
            updates[copy] = originals[copy];
            values[copy] = read_u32(&originals[copy], entry_offset) & FAT32_ENTRY_MASK;
        }
        if values[..self.fat_count as usize]
            .iter()
            .any(|value| *value != values[0])
        {
            return Err(Error::InvalidFatTable);
        }
        for copy in 0..self.fat_count as usize {
            let old = read_u32(&originals[copy], entry_offset);
            updates[copy][entry_offset..entry_offset + 4]
                .copy_from_slice(&((old & !FAT32_ENTRY_MASK) | value).to_le_bytes());
        }
        if self.journal.is_some() {
            return self.journaled_fat_entry(device, sector_index, entry_offset, value);
        }
        for copy in 0..self.fat_count as usize {
            let attempted = copy + 1;
            let relative = self
                .fat_start
                .checked_add(
                    (copy as u32)
                        .checked_mul(self.sectors_per_fat)
                        .ok_or(Error::InvalidGeometry)?,
                )
                .and_then(|base| base.checked_add(sector_index))
                .ok_or(Error::InvalidGeometry)?;
            let lba = self.absolute_lba(relative)?;
            if let Err(error) = self.write_absolute(device, lba, &updates[copy]) {
                let mut restored = true;
                for rollback_copy in (0..attempted).rev() {
                    let rollback_relative = self
                        .fat_start
                        .checked_add(
                            (rollback_copy as u32)
                                .checked_mul(self.sectors_per_fat)
                                .ok_or(Error::InvalidGeometry)?,
                        )
                        .and_then(|base| base.checked_add(sector_index))
                        .ok_or(Error::InvalidGeometry)?;
                    let rollback_lba = self.absolute_lba(rollback_relative)?;
                    restored &=
                        self.restore_sector(device, rollback_lba, &originals[rollback_copy]);
                }
                return Err(if restored { error } else { Error::PartialCopy });
            }
        }
        Ok(())
    }

    fn rollback_allocations<D: SectorDevice>(
        &self,
        device: &mut D,
        allocated: &[u32],
        old_tail: Option<(u32, u32)>,
        tail_may_be_linked: bool,
    ) -> bool {
        if tail_may_be_linked {
            if let Some((tail, old_value)) = old_tail {
                if self.set_fat_entry_all(device, tail, old_value).is_err()
                    && self.fat_entry(device, tail).ok() != Some(old_value)
                {
                    return false;
                }
            }
        }
        let mut clean = true;
        for &cluster in allocated.iter().rev() {
            if self.set_fat_entry_all(device, cluster, 0).is_err()
                && self.fat_entry(device, cluster).ok() != Some(0)
            {
                clean = false;
            }
        }
        clean
    }

    /// Rebuild configured FSInfo hints from the authoritative mirrored FAT after redo replay.
    /// A second power cut during the two sector writes is harmless: the next mount scans again.
    pub(super) fn reconcile_fsinfo_after_recovery<D: SectorDevice>(
        &self,
        device: &mut D,
    ) -> Result<(), Error<D::Error>> {
        let Some(primary_relative) = self.fs_info_sector else {
            return Ok(());
        };
        let (free_count, next_free) = self.scan_fsinfo_values(device)?;
        let primary_lba = self.absolute_lba(primary_relative)?;
        let mut lbas = [primary_lba; 2];
        let mut count = 1usize;
        if let Some(backup_relative) = self.backup_fs_info_sector {
            let backup_lba = self.absolute_lba(backup_relative)?;
            if backup_lba != primary_lba {
                lbas[count] = backup_lba;
                count += 1;
            }
        }

        for &lba in &lbas[..count] {
            let mut original = [0u8; SECTOR_SIZE];
            self.read_absolute(device, lba, &mut original)?;
            let mut updated = if self.fsinfo_sector_is_valid(&original) {
                original
            } else {
                let mut rebuilt = [0u8; SECTOR_SIZE];
                rebuilt[0..4].copy_from_slice(&FAT32_FSINFO_LEAD.to_le_bytes());
                rebuilt[484..488].copy_from_slice(&FAT32_FSINFO_STRUCT.to_le_bytes());
                rebuilt[508..512].copy_from_slice(&FAT32_FSINFO_TRAIL.to_le_bytes());
                rebuilt
            };
            updated[488..492].copy_from_slice(&free_count.to_le_bytes());
            updated[492..496].copy_from_slice(&next_free.to_le_bytes());
            if updated != original {
                self.write_absolute(device, lba, &updated)?;
            }
        }
        Ok(())
    }

    fn scan_fsinfo_values<D: SectorDevice>(
        &self,
        device: &mut D,
    ) -> Result<(u32, u32), Error<D::Error>> {
        let mut free_count = 0u32;
        let mut next_free = FAT32_FSINFO_UNKNOWN;
        for sector_index in 0..self.sectors_per_fat {
            let first_relative = self
                .fat_start
                .checked_add(sector_index)
                .ok_or(Error::InvalidGeometry)?;
            let mut first = [0u8; SECTOR_SIZE];
            self.read_absolute(device, self.absolute_lba(first_relative)?, &mut first)?;
            let mut second = [0u8; SECTOR_SIZE];
            if self.fat_count == 2 {
                let second_relative = self
                    .fat_start
                    .checked_add(self.sectors_per_fat)
                    .and_then(|value| value.checked_add(sector_index))
                    .ok_or(Error::InvalidGeometry)?;
                self.read_absolute(device, self.absolute_lba(second_relative)?, &mut second)?;
            }
            for entry_index in 0..SECTOR_SIZE / 4 {
                let cluster = sector_index
                    .checked_mul((SECTOR_SIZE / 4) as u32)
                    .and_then(|base| base.checked_add(entry_index as u32))
                    .ok_or(Error::InvalidFatTable)?;
                if cluster < 2 || cluster > self.max_cluster() {
                    continue;
                }
                let offset = entry_index * 4;
                let value = read_u32(&first, offset) & FAT32_ENTRY_MASK;
                if self.fat_count == 2 && value != (read_u32(&second, offset) & FAT32_ENTRY_MASK) {
                    return Err(Error::InvalidFatTable);
                }
                if value == 0 {
                    free_count = free_count.checked_add(1).ok_or(Error::InvalidGeometry)?;
                    if next_free == FAT32_FSINFO_UNKNOWN {
                        next_free = cluster;
                    }
                }
            }
        }
        Ok((free_count, next_free))
    }

    fn read_valid_fsinfo<D: SectorDevice>(
        &self,
        device: &mut D,
    ) -> Result<Option<FsInfoSnapshot>, Error<D::Error>> {
        let Some(relative) = self.fs_info_sector else {
            return Ok(None);
        };
        let lba = self.absolute_lba(relative)?;
        let mut original = [0u8; SECTOR_SIZE];
        self.read_absolute(device, lba, &mut original)?;
        let mut snapshot = FsInfoSnapshot {
            sectors: [FsInfoSectorSnapshot::EMPTY; 2],
            count: 0,
        };
        if self.fsinfo_sector_is_valid(&original) {
            snapshot.sectors[snapshot.count] = FsInfoSectorSnapshot { lba, original };
            snapshot.count += 1;
        }
        if let Some(backup_relative) = self.backup_fs_info_sector {
            let backup_lba = self.absolute_lba(backup_relative)?;
            if backup_lba != lba {
                let mut backup = [0u8; SECTOR_SIZE];
                self.read_absolute(device, backup_lba, &mut backup)?;
                if self.fsinfo_sector_is_valid(&backup) {
                    snapshot.sectors[snapshot.count] = FsInfoSectorSnapshot {
                        lba: backup_lba,
                        original: backup,
                    };
                    snapshot.count += 1;
                }
            }
        }
        Ok((snapshot.count != 0).then_some(snapshot))
    }

    fn fsinfo_sector_is_valid(&self, sector: &[u8; SECTOR_SIZE]) -> bool {
        let free_count = read_u32(sector, 488);
        let next_free = read_u32(sector, 492);
        let count_valid = free_count == FAT32_FSINFO_UNKNOWN || free_count <= self.cluster_count;
        let next_valid = next_free == FAT32_FSINFO_UNKNOWN
            || (next_free >= 2 && next_free <= self.max_cluster());
        read_u32(sector, 0) == FAT32_FSINFO_LEAD
            && read_u32(sector, 484) == FAT32_FSINFO_STRUCT
            && read_u32(sector, 508) == FAT32_FSINFO_TRAIL
            && count_valid
            && next_valid
    }

    fn update_fsinfo<D: SectorDevice>(
        &self,
        device: &mut D,
        snapshot: FsInfoSnapshot,
        free_count: u32,
        next_free: u32,
    ) -> Result<(), Error<D::Error>> {
        for copy in &snapshot.sectors[..snapshot.count] {
            let mut updated = copy.original;
            updated[488..492].copy_from_slice(&free_count.to_le_bytes());
            updated[492..496].copy_from_slice(&next_free.to_le_bytes());
            self.write_absolute(device, copy.lba, &updated)?;
        }
        Ok(())
    }

    fn restore_fsinfo<D: SectorDevice>(&self, device: &mut D, snapshot: FsInfoSnapshot) -> bool {
        let mut restored = true;
        for copy in snapshot.sectors[..snapshot.count].iter().rev() {
            restored &= self.restore_sector(device, copy.lba, &copy.original);
        }
        restored
    }

    fn snapshot_file_range<D: SectorDevice>(
        &self,
        device: &mut D,
        clusters: &[u32],
        cluster_bytes: usize,
        offset: usize,
        length: usize,
    ) -> Result<
        (
            [u32; MAX_WRITE_SECTORS],
            [[u8; SECTOR_SIZE]; MAX_WRITE_SECTORS],
            usize,
        ),
        Error<D::Error>,
    > {
        let first_sector = offset / SECTOR_SIZE;
        let last_sector = offset.checked_add(length - 1).ok_or(Error::FileTooLarge)? / SECTOR_SIZE;
        let count = last_sector
            .checked_sub(first_sector)
            .and_then(|value| value.checked_add(1))
            .ok_or(Error::InvalidGeometry)?;
        if count > MAX_WRITE_SECTORS {
            return Err(Error::WriteTooLarge);
        }
        let mut lbas = [0u32; MAX_WRITE_SECTORS];
        let mut sectors = [[0u8; SECTOR_SIZE]; MAX_WRITE_SECTORS];
        for index in 0..count {
            let file_sector = first_sector + index;
            let cluster_index = file_sector
                .checked_mul(SECTOR_SIZE)
                .ok_or(Error::InvalidGeometry)?
                / cluster_bytes;
            let sector_in_cluster = (file_sector * SECTOR_SIZE % cluster_bytes) / SECTOR_SIZE;
            let cluster = *clusters.get(cluster_index).ok_or(Error::ChainTooShort)?;
            lbas[index] = self.cluster_sector_lba(cluster, sector_in_cluster as u32)?;
            self.read_absolute(device, lbas[index], &mut sectors[index])?;
        }
        Ok((lbas, sectors, count))
    }

    fn write_file_range<D: SectorDevice>(
        &self,
        device: &mut D,
        lbas: &[u32; MAX_WRITE_SECTORS],
        originals: &[[u8; SECTOR_SIZE]; MAX_WRITE_SECTORS],
        offset: usize,
        input: &[u8],
    ) -> Result<(), Error<D::Error>> {
        let mut consumed = 0usize;
        while consumed < input.len() {
            let absolute = offset.checked_add(consumed).ok_or(Error::FileTooLarge)?;
            let sector_index = absolute / SECTOR_SIZE - offset / SECTOR_SIZE;
            let within = absolute % SECTOR_SIZE;
            let amount = (SECTOR_SIZE - within).min(input.len() - consumed);
            let mut updated = originals[sector_index];
            updated[within..within + amount].copy_from_slice(&input[consumed..consumed + amount]);
            if let Err(error) = self.write_absolute(device, lbas[sector_index], &updated) {
                let attempted = sector_index + 1;
                let restored =
                    self.restore_data_sectors(device, &lbas[..attempted], &originals[..attempted]);
                return Err(if restored { error } else { Error::PartialCopy });
            }
            consumed += amount;
        }
        Ok(())
    }

    fn restore_data_sectors<D: SectorDevice>(
        &self,
        device: &mut D,
        lbas: &[u32],
        originals: &[[u8; SECTOR_SIZE]],
    ) -> bool {
        if lbas.len() != originals.len() {
            return false;
        }
        let mut restored = true;
        for index in (0..lbas.len()).rev() {
            restored &= self.restore_sector(device, lbas[index], &originals[index]);
        }
        restored
    }

    fn publish_file_metadata<D: SectorDevice>(
        &self,
        device: &mut D,
        entry: Entry,
        start_cluster: u32,
        size: u32,
    ) -> Result<(), Error<D::Error>> {
        let offset = usize::from(entry.directory_offset);
        if offset > SECTOR_SIZE - 32 || offset % 32 != 0 {
            return Err(Error::InvalidGeometry);
        }
        let mut original = [0u8; SECTOR_SIZE];
        self.read_absolute(device, entry.directory_lba, &mut original)?;
        let current = &original[offset..offset + 32];
        let current_cluster =
            (u32::from(read_u16(current, 20)) << 16) | u32::from(read_u16(current, 26));
        if current[0] == 0
            || current[0] == 0xe5
            || current[11] != entry.attributes
            || current_cluster != entry.start_cluster
            || read_u32(current, 28) != entry.size
            || current[..11] != entry.short_name
        {
            return Err(Error::UnsupportedOperation);
        }
        let mut updated = original;
        let target = &mut updated[offset..offset + 32];
        target[20..22].copy_from_slice(&((start_cluster >> 16) as u16).to_le_bytes());
        target[26..28].copy_from_slice(&(start_cluster as u16).to_le_bytes());
        target[28..32].copy_from_slice(&size.to_le_bytes());
        if let Err(error) = self.write_absolute(device, entry.directory_lba, &updated) {
            if self.restore_sector(device, entry.directory_lba, &original) {
                return Err(error);
            }
            return Err(Error::PartialCopy);
        }
        Ok(())
    }

    fn directory_entry_is_original<D: SectorDevice>(&self, device: &mut D, entry: Entry) -> bool {
        let mut sector = [0u8; SECTOR_SIZE];
        if self
            .read_absolute(device, entry.directory_lba, &mut sector)
            .is_err()
        {
            return false;
        }
        let offset = usize::from(entry.directory_offset);
        if offset > SECTOR_SIZE - 32 || offset % 32 != 0 {
            return false;
        }
        let current = &sector[offset..offset + 32];
        current[0] != 0
            && current[0] != 0xe5
            && current[11] == entry.attributes
            && current[..11] == entry.short_name
            && ((u32::from(read_u16(current, 20)) << 16) | u32::from(read_u16(current, 26)))
                == entry.start_cluster
            && read_u32(current, 28) == entry.size
    }

    pub(super) fn write_absolute<D: SectorDevice>(
        &self,
        device: &mut D,
        lba: u32,
        sector: &[u8; SECTOR_SIZE],
    ) -> Result<(), Error<D::Error>> {
        self.absolute_lba(
            lba.checked_sub(self.volume_start)
                .ok_or(Error::VolumeOutOfRange)?,
        )?;
        if device.sector_count() < self.device_sectors {
            return Err(Error::VolumeOutOfRange);
        }
        device
            .write_sector(lba, sector)
            .map_err(Error::DeviceWrite)?;
        super::super::verify_written_sector(device, lba, sector)
    }

    fn restore_sector<D: SectorDevice>(
        &self,
        device: &mut D,
        lba: u32,
        original: &[u8; SECTOR_SIZE],
    ) -> bool {
        if self.write_absolute(device, lba, original).is_ok() {
            return true;
        }
        let mut observed = [0u8; SECTOR_SIZE];
        self.read_absolute(device, lba, &mut observed).is_ok() && observed == *original
    }
}
