PHDRS
{
  text PT_LOAD FILEHDR PHDRS FLAGS(5);
  dynamic PT_DYNAMIC FLAGS(6);
  data PT_LOAD FLAGS(6);
  relro 0x6474e552 FLAGS(4);
}

SECTIONS
{
  . = SIZEOF_HEADERS;
  .text : { *(.text.entry) *(.text .text.*) } :text
  .rodata : { *(.rodata .rodata.*) } :text

  . = DATA_SEGMENT_ALIGN(0x1000, 0x1000);
  . = ALIGN(0x1000);
  .dynamic : { *(.dynamic) } :data :dynamic
  .rela.dyn : { *(.rela.dyn) } :data
  .data.rel.ro :
  {
    *(.data.rel.ro .data.rel.ro.*)
  } :data
  . = DATA_SEGMENT_RELRO_END(0, .);
  .data : { *(.data .data.*) } :data
  .bss : { *(.bss .bss.*) *(COMMON) } :data
  . = DATA_SEGMENT_END(.);

  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
