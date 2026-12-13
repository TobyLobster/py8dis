; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Constants
buffer_keyboard     = 0
osbyte_flush_buffer = 21

; Memory locations

; Zero page ($0000-$00ff)
count   = $0070
lo      = $0071
hi      = $0072
save0   = $0073
save1   = $0074
save2   = $0075
other   = $0076
ptr_lo  = $0077
ptr_hi  = $0078

; OS workspace ($0800-$0dff)
buffer  = $0900

; User memory ($0e00-$7fff)
l3000   = $3000
l3100   = $3100
l3101   = $3101
l3102   = $3102
l3103   = $3103

; MOS entry points ($ffb3-$fff9)
OSWRCH  = $ffee
OSBYTE  = $fff4

    .org $2000

pydis_start:
start:
    ; Call draw_row 8 times, with X from 8 down to 1
    ldx #8                                                            ; 2000: a2 08       ..
loop_c2002:
    jsr draw_row                                                      ; 2002: 20 82 21     .!
    dex                                                               ; 2005: ca          .
    bne loop_c2002                                                    ; 2006: d0 fa       ..
    ; Call quiet 5 times
    ldy #4                                                            ; 2008: a0 04       ..
loop_c200a:
    jsr quiet                                                         ; 200a: 20 89 21     .!
    dey                                                               ; 200d: 88          .
    bpl loop_c200a                                                    ; 200e: 10 fa       ..
    lda #$0a                                                          ; 2010: a9 0a       ..
    sta count                                                         ; 2012: 85 70       .p
    ; Call quiet 10 times
loop_c2014:
    jsr quiet                                                         ; 2014: 20 89 21     .!
    dec count                                                         ; 2017: c6 70       .p
    bne loop_c2014                                                    ; 2019: d0 f9       ..
    ; Call clobber_x 3 times
    ldx #3                                                            ; 201b: a2 03       ..
loop_c201d:
    txa                                                               ; 201d: 8a          .
    pha                                                               ; 201e: 48          H
    jsr clobber_x                                                     ; 201f: 20 8f 21     .!
    pla                                                               ; 2022: 68          h
    tax                                                               ; 2023: aa          .
    dex                                                               ; 2024: ca          .
    bne loop_c201d                                                    ; 2025: d0 f6       ..
    ldx #3                                                            ; 2027: a2 03       ..
loop_c2029:
    jsr clobber_x                                                     ; 2029: 20 8f 21     .!
    dex                                                               ; 202c: ca          .   ; X=$ff
    bne loop_c2029                                                    ; 202d: d0 fa       ..  ; ALWAYS branch

    ; Call quiet then draw_row, 4 times, with X from 4 down to 1
    ldx #4                                                            ; 202f: a2 04       ..
loop_c2031:
    jsr quiet                                                         ; 2031: 20 89 21     .!
    jsr draw_row                                                      ; 2034: 20 82 21     .!
    dex                                                               ; 2037: ca          .
    bne loop_c2031                                                    ; 2038: d0 f7       ..
    ; Call quiet 8 times
    ldy #4                                                            ; 203a: a0 04       ..
loop_c203c:
    jsr quiet                                                         ; 203c: 20 89 21     .!
    jsr quiet                                                         ; 203f: 20 89 21     .!
    dey                                                               ; 2042: 88          .
    bne loop_c203c                                                    ; 2043: d0 f7       ..
    ; Call show 4 times, with A from the 4 bytes at table (last first)
    ldx #3                                                            ; 2045: a2 03       ..
loop_c2047:
    lda table,x                                                       ; 2047: bd a4 21    ..!
    jsr show                                                          ; 204a: 20 9a 21     .!
    dex                                                               ; 204d: ca          .
    bpl loop_c2047                                                    ; 204e: 10 f7       ..
    ; Print the 12 characters at buffer
    ldx #0                                                            ; 2050: a2 00       ..
loop_c2052:
    lda buffer,x                                                      ; 2052: bd 00 09    ...
    jsr OSWRCH                                                        ; 2055: 20 ee ff     .. ; Write character A
    inx                                                               ; 2058: e8          .
    cpx #$0c                                                          ; 2059: e0 0c       ..
    bne loop_c2052                                                    ; 205b: d0 f5       ..
    ; Call show 6 times, with A = $15
    ldy #6                                                            ; 205d: a0 06       ..
loop_c205f:
    lda #$15                                                          ; 205f: a9 15       ..
    ldx #0                                                            ; 2061: a2 00       ..
    jsr show                                                          ; 2063: 20 9a 21     .!
    dey                                                               ; 2066: 88          .
    bne loop_c205f                                                    ; 2067: d0 f6       ..
    ldy #6                                                            ; 2069: a0 06       ..
loop_c206b:
    lda #osbyte_flush_buffer                                          ; 206b: a9 15       ..
    ldx #buffer_keyboard                                              ; 206d: a2 00       ..  ; X=buffer number
    jsr OSBYTE                                                        ; 206f: 20 f4 ff     .. ; Flush the keyboard buffer (X=0)
    dey                                                               ; 2072: 88          .
    bne loop_c206b                                                    ; 2073: d0 f6       ..
    lda #4                                                            ; 2075: a9 04       ..
    sta count                                                         ; 2077: 85 70       .p
loop_c2079:
    jsr clobber_count                                                 ; 2079: 20 95 21     .!
    dec count                                                         ; 207c: c6 70       .p
    bne loop_c2079                                                    ; 207e: d0 f9       ..  ; ALWAYS branch

    lda lo                                                            ; 2080: a5 71       .q
    ; Shift A right 4 places
    ldy #4                                                            ; 2082: a0 04       ..
loop_c2084:
    lsr                                                               ; 2084: 4a          J
    dey                                                               ; 2085: 88          .
    bne loop_c2084                                                    ; 2086: d0 fc       ..
    ; Shift lo (16 bits) left 3 places
    ldx #3                                                            ; 2088: a2 03       ..
loop_c208a:
    asl lo                                                            ; 208a: 06 71       .q
    rol hi                                                            ; 208c: 26 72       &r
    dex                                                               ; 208e: ca          .
    bne loop_c208a                                                    ; 208f: d0 f9       ..
    ; Shift hi:lo:A (24 bits) right 2 places
    ldx #2                                                            ; 2091: a2 02       ..
loop_c2093:
    lsr hi                                                            ; 2093: 46 72       Fr
    ror lo                                                            ; 2095: 66 71       fq
    ror                                                               ; 2097: 6a          j
    dex                                                               ; 2098: ca          .
    bne loop_c2093                                                    ; 2099: d0 f8       ..
    ldx #2                                                            ; 209b: a2 02       ..
loop_c209d:
    rol lo                                                            ; 209d: 26 71       &q
    dex                                                               ; 209f: ca          .
    bne loop_c209d                                                    ; 20a0: d0 fb       ..
    ; Push save0 to save2, lo and other onto the stack
    lda save0                                                         ; 20a2: a5 73       .s
    pha                                                               ; 20a4: 48          H
    lda save1                                                         ; 20a5: a5 74       .t
    pha                                                               ; 20a7: 48          H
    lda save2                                                         ; 20a8: a5 75       .u
    pha                                                               ; 20aa: 48          H
    lda lo                                                            ; 20ab: a5 71       .q
    pha                                                               ; 20ad: 48          H
    lda other                                                         ; 20ae: a5 76       .v
    pha                                                               ; 20b0: 48          H
    jsr quiet                                                         ; 20b1: 20 89 21     .!
    ; Pull save0 to save2, lo and other from the stack
    pla                                                               ; 20b4: 68          h
    sta other                                                         ; 20b5: 85 76       .v
    pla                                                               ; 20b7: 68          h
    sta lo                                                            ; 20b8: 85 71       .q
    pla                                                               ; 20ba: 68          h
    sta save2                                                         ; 20bb: 85 75       .u
    pla                                                               ; 20bd: 68          h
    sta save1                                                         ; 20be: 85 74       .t
    pla                                                               ; 20c0: 68          h
    sta save0                                                         ; 20c1: 85 73       .s
    jsr sub_c20cc                                                     ; 20c3: 20 cc 20     .
    jsr sub_c2109                                                     ; 20c6: 20 09 21     .!
loop_c20c9:
    ; Loop forever
    jmp loop_c20c9                                                    ; 20c9: 4c c9 20    L.

sub_c20cc:
    ; On Entry:
    ;     count, hi, lo and other are inputs
    ldx count                                                         ; 20cc: a6 70       .p
    ; Call quiet X times (0 for 256)
loop_c20ce:
    jsr quiet                                                         ; 20ce: 20 89 21     .!
    dex                                                               ; 20d1: ca          .
    bne loop_c20ce                                                    ; 20d2: d0 fa       ..
    ldy count                                                         ; 20d4: a4 70       .p
    ; Call quiet Y+1 times
loop_c20d6:
    jsr quiet                                                         ; 20d6: 20 89 21     .!
    dey                                                               ; 20d9: 88          .
    bpl loop_c20d6                                                    ; 20da: 10 fa       ..
    ldx count                                                         ; 20dc: a6 70       .p
    ; Call quiet 10-X times
loop_c20de:
    jsr quiet                                                         ; 20de: 20 89 21     .!
    inx                                                               ; 20e1: e8          .
    cpx #$0a                                                          ; 20e2: e0 0a       ..
    bne loop_c20de                                                    ; 20e4: d0 f8       ..
    ; Call quiet N times, N being count (0 for 256)
loop_c20e6:
    jsr quiet                                                         ; 20e6: 20 89 21     .!
    dec count                                                         ; 20e9: c6 70       .p
    bne loop_c20e6                                                    ; 20eb: d0 f9       ..
    ldx other                                                         ; 20ed: a6 76       .v
    ; Call draw_row X times (0 for 256), with X counting down to 1
loop_c20ef:
    jsr draw_row                                                      ; 20ef: 20 82 21     .!
    dex                                                               ; 20f2: ca          .
    bne loop_c20ef                                                    ; 20f3: d0 fa       ..
    ldx count                                                         ; 20f5: a6 70       .p
    ; Shift lo (16 bits) left X places (0 for 256)
loop_c20f7:
    asl lo                                                            ; 20f7: 06 71       .q
    rol hi                                                            ; 20f9: 26 72       &r
    dex                                                               ; 20fb: ca          .
    bne loop_c20f7                                                    ; 20fc: d0 f9       ..
    lda hi                                                            ; 20fe: a5 72       .r
    ldx other                                                         ; 2100: a6 76       .v
    beq return_1                                                      ; 2102: f0 04       ..
    ; Shift A right X places
loop_c2104:
    lsr                                                               ; 2104: 4a          J
    dex                                                               ; 2105: ca          .
    bne loop_c2104                                                    ; 2106: d0 fc       ..
return_1:
    rts                                                               ; 2108: 60          `

sub_c2109:
    ; On Entry:
    ;     count, hi, lo and other are inputs
    ldx count                                                         ; 2109: a6 70       .p
    ; Print "*", X times (0 for 256)
loop_c210b:
    lda #$2a ; '*'                                                    ; 210b: a9 2a       .*
    jsr OSWRCH                                                        ; 210d: 20 ee ff     .. ; Write character 42
    dex                                                               ; 2110: ca          .
    bne loop_c210b                                                    ; 2111: d0 f8       ..
    ldy other                                                         ; 2113: a4 76       .v
    ; Print Y+1 spaces
loop_c2115:
    lda #$20 ; ' '                                                    ; 2115: a9 20       .
    jsr OSWRCH                                                        ; 2117: 20 ee ff     .. ; Write character 32
    dey                                                               ; 211a: 88          .
    bpl loop_c2115                                                    ; 211b: 10 f8       ..
    ldx count                                                         ; 211d: a6 70       .p
    ; Print "-", X times (0 for 256)
    lda #$2d ; '-'                                                    ; 211f: a9 2d       .-
loop_c2121:
    jsr OSWRCH                                                        ; 2121: 20 ee ff     .. ; Write character 45
    dex                                                               ; 2124: ca          .
    bne loop_c2121                                                    ; 2125: d0 fa       ..
    ; Call show 4 times, with A from $10 up to $13
    ldy #$10                                                          ; 2127: a0 10       ..
loop_c2129:
    tya                                                               ; 2129: 98          .
    pha                                                               ; 212a: 48          H
    jsr show                                                          ; 212b: 20 9a 21     .!
    pla                                                               ; 212e: 68          h
    tay                                                               ; 212f: a8          .
    iny                                                               ; 2130: c8          .
    cpy #$14                                                          ; 2131: c0 14       ..
    bne loop_c2129                                                    ; 2133: d0 f4       ..
    ; Push ptr onto the stack
    lda ptr_hi                                                        ; 2135: a5 78       .x
    pha                                                               ; 2137: 48          H
    lda ptr_lo                                                        ; 2138: a5 77       .w
    pha                                                               ; 213a: 48          H
    jsr quiet                                                         ; 213b: 20 89 21     .!
    ; Pull ptr from the stack
    pla                                                               ; 213e: 68          h
    sta ptr_lo                                                        ; 213f: 85 77       .w
    pla                                                               ; 2141: 68          h
    sta ptr_hi                                                        ; 2142: 85 78       .x
    ; Call show 3 times, with A = $9f, $bf and $df
    ldx #3                                                            ; 2144: a2 03       ..
    lda #$9f                                                          ; 2146: a9 9f       ..
loop_c2148:
    jsr show                                                          ; 2148: 20 9a 21     .!
    clc                                                               ; 214b: 18          .
    adc #$20 ; ' '                                                    ; 214c: 69 20       i
    dex                                                               ; 214e: ca          .
    bne loop_c2148                                                    ; 214f: d0 f7       ..
    lda #1                                                            ; 2151: a9 01       ..
    sta count                                                         ; 2153: 85 70       .p
    ; Call use_count 4 times, with count from 1 up to 4
loop_c2155:
    jsr use_count                                                     ; 2155: 20 9e 21     .!
    inc count                                                         ; 2158: e6 70       .p
    lda count                                                         ; 215a: a5 70       .p
    cmp #5                                                            ; 215c: c9 05       ..
    bne loop_c2155                                                    ; 215e: d0 f5       ..
    lda hi                                                            ; 2160: a5 72       .r
    ldy count                                                         ; 2162: a4 70       .p
    ; Add lo to A Y times (0 for 256)
loop_c2164:
    clc                                                               ; 2164: 18          .
    adc lo                                                            ; 2165: 65 71       eq
    dey                                                               ; 2167: 88          .
    bne loop_c2164                                                    ; 2168: d0 fa       ..
    ; Divide A by $0a, adding the quotient to Y and leaving the remainder in A
    ldy #0                                                            ; 216a: a0 00       ..
loop_c216c:
    cmp #$0a                                                          ; 216c: c9 0a       ..
    bcc c2175                                                         ; 216e: 90 05       ..
    iny                                                               ; 2170: c8          .
    sbc #$0a                                                          ; 2171: e9 0a       ..
    bcs loop_c216c                                                    ; 2173: b0 f7       ..  ; ALWAYS branch

c2175:
    sta lo                                                            ; 2175: 85 71       .q
    ; Divide A by hi, adding the quotient to other (A is left as the remainder less hi)
loop_c2177:
    sec                                                               ; 2177: 38          8
    sbc hi                                                            ; 2178: e5 72       .r
    bcc return_2                                                      ; 217a: 90 05       ..
    inc other                                                         ; 217c: e6 76       .v
    jmp loop_c2177                                                    ; 217e: 4c 77 21    Lw!

return_2:
    rts                                                               ; 2181: 60          `

draw_row:
    ; On Entry:
    ;     X is an input
    ; On Exit:
    ;     X is preserved
    lda table,x                                                       ; 2182: bd a4 21    ..!
    sta l3000,x                                                       ; 2185: 9d 00 30    ..0
    rts                                                               ; 2188: 60          `

quiet:
    ; On Exit:
    ;     X and Y are preserved
    lda #0                                                            ; 2189: a9 00       ..
    sta l3100                                                         ; 218b: 8d 00 31    ..1
    rts                                                               ; 218e: 60          `

clobber_x:
    ; On Exit:
    ;     X: 0
    ldx #0                                                            ; 218f: a2 00       ..
    stx l3101                                                         ; 2191: 8e 01 31    ..1
    rts                                                               ; 2194: 60          `

clobber_count:
    ; On Exit:
    ;     count: 0
    lda #0                                                            ; 2195: a9 00       ..
    sta count                                                         ; 2197: 85 70       .p
    rts                                                               ; 2199: 60          `

show:
    ; On Entry:
    ;     A is an input
    ; On Exit:
    ;     A, X and Y are preserved
    sta l3102                                                         ; 219a: 8d 02 31    ..1
    rts                                                               ; 219d: 60          `

use_count:
    ; On Entry:
    ;     count is an input
    lda count                                                         ; 219e: a5 70       .p
    sta l3103                                                         ; 21a0: 8d 03 31    ..1
    rts                                                               ; 21a3: 60          `

; A table of 4 bytes, indexed by X (0 to 3), read at $2047
table:
    .byte 1, 2, 3, 4                                                  ; 21a4: 01 02 03... ...
    .byte 5, 6, 7, 8, 9                                               ; 21a8: 05 06 07... ...
pydis_end:


; Automatically generated labels:
;     c2175
;     l3000
;     l3100
;     l3101
;     l3102
;     l3103
;     loop_c2002
;     loop_c200a
;     loop_c2014
;     loop_c201d
;     loop_c2029
;     loop_c2031
;     loop_c203c
;     loop_c2047
;     loop_c2052
;     loop_c205f
;     loop_c206b
;     loop_c2079
;     loop_c2084
;     loop_c208a
;     loop_c2093
;     loop_c209d
;     loop_c20c9
;     loop_c20ce
;     loop_c20d6
;     loop_c20de
;     loop_c20e6
;     loop_c20ef
;     loop_c20f7
;     loop_c2104
;     loop_c210b
;     loop_c2115
;     loop_c2121
;     loop_c2129
;     loop_c2148
;     loop_c2155
;     loop_c2164
;     loop_c216c
;     loop_c2177
;     return_1
;     return_2
;     sub_c20cc
;     sub_c2109

; Stats:
;
;     Total size (Code + Data) = 429 bytes
;     Code                     = 420 bytes (98%)
;     Data                     = 9 bytes (2%)
;
;     Number of instructions   = 222
;     Number of data bytes     = 9 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

