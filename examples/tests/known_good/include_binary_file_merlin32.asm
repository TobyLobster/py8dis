; Assemble with Merlin 32, which writes the program to the file DSK names
; (include_binary_file_merlin32), in the same folder ('.' is the macro folder, which
; Merlin 32 needs, though there are no macros):
;     merlin32 . include_binary_file_merlin32.asm

    typ $06
    dsk include_binary_file_merlin32

    org $0e00

pydis_start
    asc 'Hello'                                                       ; 0e00: 48 65 6c... Hel
    putbin ../orig/include_binary_data.bin
    asc ' world'                                                      ; 0e0d: 20 77 6f...  wo
pydis_end


; Stats:
;
;     Total size (Code + Data) = 19 bytes
;     Code                     = 0 bytes (0%)
;     Data                     = 19 bytes (100%)
;
;     Number of instructions   = 0
;     Number of data bytes     = 8 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 11 bytes
;     Number of strings        = 2
