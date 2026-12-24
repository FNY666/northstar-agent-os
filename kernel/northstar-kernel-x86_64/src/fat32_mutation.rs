use super::*;
const MAX_LONG_CREATE_SLOTS: usize = (MAX_LFN_CODE_UNITS + 12) / 13 + 1;
const MAX_WRITE_SECTORS: usize = (MAX_WRITE_BYTES + SECTOR_SIZE - 1) / SECTOR_SIZE + 1;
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

impl Volume {
    /// Exclusively create an empty regular file in the root or an existing directory.
    /// Long names use standard VFAT records and a collision-free 8.3 alias.
    pub fn create_file<D: SectorDevice>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<(), Error<D::Error>> {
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
            for index in 0..requested {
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

    fn stage_directory_patch<D: SectorDevice>(
        &self,
        device: &mut D,
        patches: &mut [DirectoryPatch; MAX_DIRECTORY_PATCHES],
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

    fn write_absolute<D: SectorDevice>(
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
        device.write_sector(lba, sector).map_err(Error::DeviceWrite)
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
