SECTIONS {
	.plt (NOLOAD) : { BYTE(0) }
	.init.plt (NOLOAD) : { BYTE(0) }
	.text.ftrace_trampoline (NOLOAD) : { BYTE(0) }
	.kpm.str : { *(.rodata.str1.1) *(.rodata.str1.2) *(.rodata.str1.4) *(.rodata.str2.*) *(.rodata.str4.*) *(.rodata.str8.*) *(.rodata.str*) }
	.kpm.once : { *(.kpm.once .kpm.once.*) }
}
