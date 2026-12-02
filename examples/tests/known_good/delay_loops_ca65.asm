; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
l0070   = $0070
l0071   = $0071
l0072   = $0072

; Other
l7000   = $7000

    .org $2000

pydis_start:
start:
    jsr sub_c2022                                                     ; 2000: 20 22 20     "
    jsr sub_c2028                                                     ; 2003: 20 28 20     (
    jsr sub_c2033                                                     ; 2006: 20 33 20     3
    jsr sub_c203e                                                     ; 2009: 20 3e 20     >
    jsr sub_c2046                                                     ; 200c: 20 46 20     F
    jsr sub_c204c                                                     ; 200f: 20 4c 20     L
    jsr sub_c205a                                                     ; 2012: 20 5a 20     Z
    jsr sub_c2066                                                     ; 2015: 20 66 20     f
    jsr sub_c2071                                                     ; 2018: 20 71 20     q
    jsr c207f                                                         ; 201b: 20 7f 20     .
    jsr sub_c20fc                                                     ; 201e: 20 fc 20     .
    rts                                                               ; 2021: 60          `

; $2022 referenced 1 time by $2000
sub_c2022:
    ldx #0                                                            ; 2022: a2 00       ..
    ; Wait for 1279 cycles
; $2024 referenced 1 time by $2025
loop_c2024:
    dex                                                               ; 2024: ca          .
    bne loop_c2024                                                    ; 2025: d0 fd       ..
    rts                                                               ; 2027: 60          `

; $2028 referenced 1 time by $2003
sub_c2028:
    ldx #2                                                            ; 2028: a2 02       ..
    ; Wait for 1281 cycles
; $202a referenced 1 time by $2030
loop_c202a:
    ldy #$7f                                                          ; 202a: a0 7f       ..
; $202c referenced 1 time by $202d
loop_c202c:
    dey                                                               ; 202c: 88          .
    bne loop_c202c                                                    ; 202d: d0 fd       ..
    dex                                                               ; 202f: ca          .
    bne loop_c202a                                                    ; 2030: d0 f8       ..
    rts                                                               ; 2032: 60          `

; $2033 referenced 1 time by $2006
sub_c2033:
    ldy #$10                                                          ; 2033: a0 10       ..
    ldx #0                                                            ; 2035: a2 00       ..
    ; Wait for 20543 cycles
; $2037 referenced 2 times by $2038, $203b
c2037:
    dex                                                               ; 2037: ca          .
    bne c2037                                                         ; 2038: d0 fd       ..
    dey                                                               ; 203a: 88          .
    bne c2037                                                         ; 203b: d0 fa       ..
    rts                                                               ; 203d: 60          `

; $203e referenced 1 time by $2009
sub_c203e:
    ldy #$0a                                                          ; 203e: a0 0a       ..
    ; Wait for 89 cycles
; $2040 referenced 1 time by $2043
loop_c2040:
    nop                                                               ; 2040: ea          .
    nop                                                               ; 2041: ea          .
    dey                                                               ; 2042: 88          .
    bne loop_c2040                                                    ; 2043: d0 fb       ..
    rts                                                               ; 2045: 60          `

; $2046 referenced 1 time by $200c
sub_c2046:
    ; On Entry:
    ;     l0070 is an input
    ldx l0070                                                         ; 2046: a6 70       .p
    ; Wait for 5*X-1 cycles
; $2048 referenced 1 time by $2049
loop_c2048:
    dex                                                               ; 2048: ca          .
    bne loop_c2048                                                    ; 2049: d0 fd       ..
    rts                                                               ; 204b: 60          `

; $204c referenced 1 time by $200f
sub_c204c:
    lda #3                                                            ; 204c: a9 03       ..
    sta l0071                                                         ; 204e: 85 71       .q
    ; Wait for 3866 cycles
; $2050 referenced 1 time by $2057
loop_c2050:
    ldx #0                                                            ; 2050: a2 00       ..
; $2052 referenced 1 time by $2053
loop_c2052:
    dex                                                               ; 2052: ca          .
    bne loop_c2052                                                    ; 2053: d0 fd       ..
    dec l0071                                                         ; 2055: c6 71       .q
    bne loop_c2050                                                    ; 2057: d0 f7       ..
    rts                                                               ; 2059: 60          `

; $205a referenced 1 time by $2012
sub_c205a:
    ; On Entry:
    ;     l0072 is an input
    ldx #0                                                            ; 205a: a2 00       ..
    ; Wait for 1289*N-1 cycles, N being l0072 (0 for 256)
; $205c referenced 1 time by $2063
loop_c205c:
    ldy #0                                                            ; 205c: a0 00       ..
; $205e referenced 1 time by $205f
loop_c205e:
    dey                                                               ; 205e: 88          .
    bne loop_c205e                                                    ; 205f: d0 fd       ..
    dec l0072                                                         ; 2061: c6 72       .r
    bne loop_c205c                                                    ; 2063: d0 f7       ..
    rts                                                               ; 2065: 60          `

; $2066 referenced 1 time by $2015
sub_c2066:
    ; On Entry:
    ;     l0070 is an input
    lda l0070                                                         ; 2066: a5 70       .p
    and #1                                                            ; 2068: 29 01       ).
    ora #2                                                            ; 206a: 09 02       ..
    tax                                                               ; 206c: aa          .
    ; Wait for 9 to 14 cycles
; $206d referenced 1 time by $206e
loop_c206d:
    dex                                                               ; 206d: ca          .
    bne loop_c206d                                                    ; 206e: d0 fd       ..
    rts                                                               ; 2070: 60          `

; $2071 referenced 1 time by $2018
sub_c2071:
    ; On Entry:
    ;     A: 2 or 3
    ; On Exit:
    ;     X: 0
    ;     Y: 0
    ldx #3                                                            ; 2071: a2 03       ..
; $2073 referenced 1 time by $207c
loop_c2073:
    sta l7000,x                                                       ; 2073: 9d 00 70    ..p
    ldy #4                                                            ; 2076: a0 04       ..
    ; Wait for 19 cycles
; $2078 referenced 1 time by $2079
loop_c2078:
    dey                                                               ; 2078: 88          .
    bne loop_c2078                                                    ; 2079: d0 fd       ..
    dex                                                               ; 207b: ca          .
    bne loop_c2073                                                    ; 207c: d0 f5       ..
    rts                                                               ; 207e: 60          `

; $207f referenced 2 times by $201b, $2081
c207f:
    ; On Entry:
    ;     X: 0
    ;     Y: 0
    dey                                                               ; 207f: 88          .   ; Y=$ff
    dex                                                               ; 2080: ca          .   ; X=$ff
    bpl c207f                                                         ; 2081: 10 fc       ..
    rts                                                               ; 2083: 60          `

    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0  ; 2084: 00 00 00... ...
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0  ; 2098: 00 00 00... ...
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0  ; 20ac: 00 00 00... ...
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0  ; 20c0: 00 00 00... ...
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0  ; 20d4: 00 00 00... ...
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0  ; 20e8: 00 00 00... ...

; $20fc referenced 1 time by $201e
sub_c20fc:
    ldx #3                                                            ; 20fc: a2 03       ..
    ; Wait for 16 cycles
; $20fe referenced 1 time by $20ff
loop_c20fe:
    dex                                                               ; 20fe: ca          .
    bne loop_c20fe                                                    ; 20ff: d0 fd       ..
    rts                                                               ; 2101: 60          `

pydis_end:


; Label references by decreasing frequency:
;     c2037:        2
;     c207f:        2
;     l0070:        2
;     l0071:        2
;     l0072:        1
;     l7000:        1
;     loop_c2024:   1
;     loop_c202a:   1
;     loop_c202c:   1
;     loop_c2040:   1
;     loop_c2048:   1
;     loop_c2050:   1
;     loop_c2052:   1
;     loop_c205c:   1
;     loop_c205e:   1
;     loop_c206d:   1
;     loop_c2073:   1
;     loop_c2078:   1
;     loop_c20fe:   1
;     sub_c2022:    1
;     sub_c2028:    1
;     sub_c2033:    1
;     sub_c203e:    1
;     sub_c2046:    1
;     sub_c204c:    1
;     sub_c205a:    1
;     sub_c2066:    1
;     sub_c2071:    1
;     sub_c20fc:    1

; Automatically generated labels:
;     c2037
;     c207f
;     l0070
;     l0071
;     l0072
;     l7000
;     loop_c2024
;     loop_c202a
;     loop_c202c
;     loop_c2040
;     loop_c2048
;     loop_c2050
;     loop_c2052
;     loop_c205c
;     loop_c205e
;     loop_c206d
;     loop_c2073
;     loop_c2078
;     loop_c20fe
;     sub_c2022
;     sub_c2028
;     sub_c2033
;     sub_c203e
;     sub_c2046
;     sub_c204c
;     sub_c205a
;     sub_c2066
;     sub_c2071
;     sub_c20fc

; Stats:
;
;     Total size (Code + Data) = 258 bytes
;     Code                     = 138 bytes (53%)
;     Data                     = 120 bytes (47%)
;
;     Number of instructions   = 78
;     Number of data bytes     = 120 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

