; Assemble with Merlin 32, which writes the program to the file DSK names
; (string_stuff3_merlin32), in the same folder ('.' is the macro folder, which
; Merlin 32 needs, though there are no macros):
;     merlin32 . string_stuff3_merlin32.asm

    typ $06
    dsk string_stuff3_merlin32

    org $0e00

pydis_start
    dfb l0e06 - l0e01                                                 ; 0e00: 05          .
l0e01
    asc 'hello'                                                       ; 0e01: 68 65 6c... hel
l0e06
    dfb pydis_end - l0e07                                             ; 0e06: 05          .
l0e07
    asc 'wo', $0d, 'ld'                                               ; 0e07: 77 6f 0d... wo.
pydis_end

    err l0e06 - l0e01 - $05
    err pydis_end - l0e07 - $05

; Stats:
;
;     Total size (Code + Data) = 12 bytes
;     Code                     = 0 bytes (0%)
;     Data                     = 12 bytes (100%)
;
;     Number of instructions   = 0
;     Number of data bytes     = 2 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 10 bytes
;     Number of strings        = 2
