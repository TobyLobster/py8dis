; Assemble with Baron, which writes the program to the file named in its
; section (split_baron), in the folder given with -p:
;     baron -p . split_baron.asm

; Memory locations

; Zero page (&0000-&00ff)
l0070   = &0070

; MOS entry points (&ffb3-&fff9)
OSASCI  = &ffe3

section pydis, org = &0900, filename = "split_baron"

; ***************************************************************************************
; On Exit:
;     X is preserved
; ***************************************************************************************
; &0900 referenced 1 time by &2006
.pydis_start
.print_and_inc_zp
    lda l0070                                                         ; 0900: a5 70       .p
    jsr sub_c0908                                                     ; 0902: 20 08 09     ..
    sta l0070                                                         ; 0905: 85 70       .p
    rts                                                               ; 0907: 60          `

; ***************************************************************************************
; On Entry:
;     A is an input
; On Exit:
;     X is preserved
; ***************************************************************************************
; &0908 referenced 1 time by &0902
.sub_c0908
    jsr OSASCI                                                        ; 0908: 20 e3 ff     .. ; Write character A
    clc                                                               ; 090b: 18          .
    adc #1                                                            ; 090c: 69 01       i.
    rts                                                               ; 090e: 60          `


    skipto &2000

    lda #&61 ; 'a'                                                    ; 2000: a9 61       .a
    ldx #&0a                                                          ; 2002: a2 0a       ..
    sta l0070                                                         ; 2004: 85 70       .p
; &2006 referenced 1 time by &200a
.loop_c2006
    jsr print_and_inc_zp                                              ; 2006: 20 00 09     ..
    dex                                                               ; 2009: ca          .
    bne loop_c2006                                                    ; 200a: d0 fa       ..
    ; Start a new line
    lda #&0d                                                          ; 200c: a9 0d       ..
    jmp OSASCI                                                        ; 200e: 4c e3 ff    L.. ; Write newline (characters 10 and 13)

.pydis_end


endsection

; Label references by decreasing frequency:
;     l0070:              3
;     OSASCI:             2
;     loop_c2006:         1
;     print_and_inc_zp:   1
;     pydis_start:        1
;     sub_c0908:          1

; Automatically generated labels:
;     l0070
;     loop_c2006
;     sub_c0908

; Stats:
;
;     Total size (Code + Data) = 32 bytes
;     Code                     = 32 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 16
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0
