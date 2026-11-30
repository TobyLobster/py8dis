; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
l0040   = $0040
l0070   = $0070
l0071   = $0071
l0081   = $0081
l0082   = $0082
l0083   = $0083
l0090   = $0090
l00c0   = $00c0

; Other
l0400   = $0400

    .org $2000

pydis_start:
start:
    lda #9                                                            ; 2000: a9 09       ..  A:09 X:-- Y:-- n---z-
    jsr sub_c2022                                                     ; 2002: 20 22 20     "  A:09 X:-- Y:ff ------
    sta l0081                                                         ; 2005: 85 81       ..  A:09 X:-- Y:ff ------ [81]:09
    lda #7                                                            ; 2007: a9 07       ..  A:07 X:-- Y:ff n---z- [81]:09
    sta l0090                                                         ; 2009: 85 90       ..  A:07 X:-- Y:ff n---z- [81]:09 [90]:07
    jsr sub_c202f                                                     ; 200b: 20 2f 20     /  A:00 X:ff Y:ff N----- [81]:09 [90]:07
    lda l0090                                                         ; 200e: a5 90       ..  A:07 X:ff Y:ff n---z- [81]:09 [90]:07
    sta l0082                                                         ; 2010: 85 82       ..  A:07 X:ff Y:ff n---z- [81]:09 [82]:07 [90]:07
    lda #0                                                            ; 2012: a9 00       ..  A:00 X:ff Y:ff n---Z- [81]:09 [82]:07 [90]:07
    sta l0070                                                         ; 2014: 85 70       .p  A:00 X:ff Y:ff n---Z- [70]:00 [81]:09 [82]:07 [90]:07
    lda #4                                                            ; 2016: a9 04       ..  A:04 X:ff Y:ff n---z- [70]:00 [81]:09 [82]:07 [90]:07
    sta l0071                                                         ; 2018: 85 71       .q  A:04 X:ff Y:ff n---z- [70]:00 [71]:04 [81]:09 [82]:07 [90]:07
    lda #3                                                            ; 201a: a9 03       ..  A:03 X:ff Y:ff n---z- [70]:00 [71]:04 [81]:09 [82]:07 [90]:07
    jsr sub_c2039                                                     ; 201c: 20 39 20     9  A:03 X:ff Y:00 ------ [70]:00 [71]:04 [81]:09 [82]:07 [90]:07
    sta l0083                                                         ; 201f: 85 83       ..  A:03 X:ff Y:00 ------ [70]:00 [71]:04 [81]:09 [82]:07 [83]:03 [90]:07
    rts                                                               ; 2021: 60          `   A:-- X:-- Y:-- ------

sub_c2022:
    ; On Exit:
    ;     A is preserved
    pha                                                               ; 2022: 48          H   A:09 X:-- Y:-- n---z-
    ldy #7                                                            ; 2023: a0 07       ..  A:09 X:-- Y:07 n---z-
    lda #0                                                            ; 2025: a9 00       ..  A:00 X:-- Y:07 n---Z-
    ; Clear 8 bytes of memory from l00c0 onwards
loop_c2027:
    sta l00c0,y                                                       ; 2027: 99 c0 00    ... A:00 X:-- Y:0- n----- ; A=0
    dey                                                               ; 202a: 88          .   A:00 X:-- Y:-- ------
    bpl loop_c2027                                                    ; 202b: 10 fa       ..  A:00 X:-- Y:ff N-----
    pla                                                               ; 202d: 68          h   A:-- X:-- Y:ff ------
    rts                                                               ; 202e: 60          `   A:-- X:-- Y:-- ------

sub_c202f:
    ldx #7                                                            ; 202f: a2 07       ..  A:07 X:07 Y:ff n---z- [81]:09 [90]:07
    lda #0                                                            ; 2031: a9 00       ..  A:00 X:07 Y:ff n---Z- [81]:09 [90]:07
    ; Clear 8 bytes of memory from l0040 onwards
loop_c2033:
    sta l0040,x                                                       ; 2033: 95 40       .@  A:00 X:0- Y:ff n----- ; A=0
    dex                                                               ; 2035: ca          .   A:00 X:-- Y:ff ------
    bpl loop_c2033                                                    ; 2036: 10 fb       ..  A:00 X:ff Y:ff N-----
    rts                                                               ; 2038: 60          `   A:-- X:-- Y:-- ------

sub_c2039:
    ; On Entry:
    ;     l0070: 0
    ;     l0070+1: 4
    ; On Exit:
    ;     A is preserved
    pha                                                               ; 2039: 48          H   A:03 X:ff Y:ff n---z- [70]:00 [71]:04 [81]:09 [82]:07 [90]:07
    ldy #0                                                            ; 203a: a0 00       ..  A:03 X:ff Y:00 n---Z- [70]:00 [71]:04 [81]:09 [82]:07 [90]:07
    lda #0                                                            ; 203c: a9 00       ..  A:00 X:ff Y:00 n---Z- [70]:00 [71]:04 [81]:09 [82]:07 [90]:07
    ; Clear 256 bytes of memory from l0400 onwards
loop_c203e:
    sta (l0070),y                                                     ; 203e: 91 70       .p  A:00 X:ff Y:-- ------ [70]:00 [71]:04 ; A=0
    iny                                                               ; 2040: c8          .   A:00 X:ff Y:-- ------ [70]:00 [71]:04
    bne loop_c203e                                                    ; 2041: d0 fb       ..  A:00 X:ff Y:00 n---Z- [70]:00 [71]:04
    pla                                                               ; 2043: 68          h   A:-- X:ff Y:00 ------ [70]:00 [71]:04
    rts                                                               ; 2044: 60          `   A:-- X:-- Y:-- ------

pydis_end:


; Automatically generated labels:
;     l0040
;     l0070
;     l0071
;     l0081
;     l0082
;     l0083
;     l0090
;     l00c0
;     l0400
;     loop_c2027
;     loop_c2033
;     loop_c203e
;     sub_c2022
;     sub_c202f
;     sub_c2039

; Stats:
;
;     Total size (Code + Data) = 69 bytes
;     Code                     = 69 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 38
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

