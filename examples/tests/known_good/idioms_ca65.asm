; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
src     = $0070
l0071   = $0071
dst     = $0072
l0073   = $0073
count   = $0074
vol_lo  = $0075
vol_hi  = $0076

; Other
l0400   = $0400
l0500   = $0500
l0e00   = $0e00
l1e00   = $1e00
l3000   = $3000
l3100   = $3100
l5800   = $5800
lff00   = $ff00
lffee   = $ffee

    .org $2000

pydis_start:
start:
    .word sub_c2038, sub_c2042, sub_c2050, sub_c2057, sub_c2061       ; 2000: 38 20 42... 8 B
    .word sub_c206d, sub_c2077, sub_c207d, sub_c2083, sub_c2089       ; 200a: 6d 20 77... m w
    .word sub_c208f, sub_c2099, sub_c20a7, sub_c20b8, sub_c20c8       ; 2014: 8f 20 99... . .
    .word sub_c20d8,     c20e9, sub_c20f8, sub_c2102, sub_c2109       ; 201e: d8 20 e9... . .
    .word sub_c2115, sub_c211d, sub_c2127, sub_c2138, sub_c214f       ; 2028: 15 21 1d... .!.
    .word sub_c2172, sub_c2186, sub_c2196                             ; 2032: 72 21 86... r!.

sub_c2038:
    ; Convert A (0 to 15) to a hex digit ('0' to '9', 'A' to 'F')
    cld                                                               ; 2038: d8          .
    cmp #$0a                                                          ; 2039: c9 0a       ..
    bcc c203f                                                         ; 203b: 90 02       ..
    adc #6                                                            ; 203d: 69 06       i.  ; Carry is set, so adding 7
c203f:
    adc #$30 ; '0'                                                    ; 203f: 69 30       i0
    rts                                                               ; 2041: 60          `

sub_c2042:
    ; Convert the low 4 bits of A to a hex digit ('0' to '9', 'A' to 'F')
    cld                                                               ; 2042: d8          .
    and #$0f                                                          ; 2043: 29 0f       ).
    cmp #$0a                                                          ; 2045: c9 0a       ..
    bcc c204b                                                         ; 2047: 90 02       ..
    adc #6                                                            ; 2049: 69 06       i.  ; Carry is set, so adding 7
c204b:
    adc #$30 ; '0'                                                    ; 204b: 69 30       i0
    jmp lffee                                                         ; 204d: 4c ee ff    L..

sub_c2050:
    ; Convert A (0 to 15) to a hex digit ('0' to '9', 'A' to 'F'), using decimal mode
    sed                                                               ; 2050: f8          .
    cmp #$0a                                                          ; 2051: c9 0a       ..
    adc #$30 ; '0'                                                    ; 2053: 69 30       i0
    cld                                                               ; 2055: d8          .
    rts                                                               ; 2056: 60          `

sub_c2057:
    ; Convert A (0 to 15) to a hex digit ('0' to '9', 'a' to 'f')
    cld                                                               ; 2057: d8          .
    cmp #$0a                                                          ; 2058: c9 0a       ..
    bcc c205e                                                         ; 205a: 90 02       ..
    adc #$26 ; '&'                                                    ; 205c: 69 26       i&  ; Carry is set, so adding 39
c205e:
    adc #$30 ; '0'                                                    ; 205e: 69 30       i0
    rts                                                               ; 2060: 60          `

sub_c2061:
    ; Convert the low 4 bits of A to a hex digit ('0' to '9', 'A' to 'F', with bit 7
    ; set)
    cld                                                               ; 2061: d8          .
    and #$0f                                                          ; 2062: 29 0f       ).
    ora #$b0                                                          ; 2064: 09 b0       ..
    cmp #$ba                                                          ; 2066: c9 ba       ..
    bcc return_1                                                      ; 2068: 90 02       ..
    adc #6                                                            ; 206a: 69 06       i.  ; Carry is set, so adding 7
return_1:
    rts                                                               ; 206c: 60          `

sub_c206d:
    cld                                                               ; 206d: d8          .
    cmp #$0a                                                          ; 206e: c9 0a       ..
    bcc c2074                                                         ; 2070: 90 02       ..
    adc #5                                                            ; 2072: 69 05       i.  ; Carry is set, so adding 6
c2074:
    adc #$30 ; '0'                                                    ; 2074: 69 30       i0
    rts                                                               ; 2076: 60          `

sub_c2077:
    ; Negate A
    eor #$ff                                                          ; 2077: 49 ff       I.
    clc                                                               ; 2079: 18          .
    adc #1                                                            ; 207a: 69 01       i.
    rts                                                               ; 207c: 60          `

sub_c207d:
    ; Set A to 9 - A
    eor #$ff                                                          ; 207d: 49 ff       I.
    sec                                                               ; 207f: 38          8
    adc #9                                                            ; 2080: 69 09       i.  ; Carry is set, so adding 10
    rts                                                               ; 2082: 60          `

sub_c2083:
    ; Set A to count - A
    eor #$ff                                                          ; 2083: 49 ff       I.
    sec                                                               ; 2085: 38          8
    adc count                                                         ; 2086: 65 74       et  ; +1 because carry is set
    rts                                                               ; 2088: 60          `

sub_c2089:
    clc                                                               ; 2089: 18          .
    ; Negate A
    eor #$ff                                                          ; 208a: 49 ff       I.
    adc #1                                                            ; 208c: 69 01       i.
    rts                                                               ; 208e: 60          `

sub_c208f:
    ; Set A to its absolute value, less 1 if it's negative
    cmp #0                                                            ; 208f: c9 00       ..
    bpl c2095                                                         ; 2091: 10 02       ..
    eor #$ff                                                          ; 2093: 49 ff       I.
c2095:
    clc                                                               ; 2095: 18          .
    adc #1                                                            ; 2096: 69 01       i.
    rts                                                               ; 2098: 60          `

sub_c2099:
    ; Set vol to -A (16 bits)
    eor #$ff                                                          ; 2099: 49 ff       I.
    clc                                                               ; 209b: 18          .
    adc #1                                                            ; 209c: 69 01       i.
    sta vol_lo                                                        ; 209e: 85 75       .u
    lda #$ff                                                          ; 20a0: a9 ff       ..
    adc #0                                                            ; 20a2: 69 00       i.
    sta vol_hi                                                        ; 20a4: 85 76       .v
    rts                                                               ; 20a6: 60          `

sub_c20a7:
    ldy #0                                                            ; 20a7: a0 00       ..
    ; Copy X pages of memory from the address in src to the address in dst
c20a9:
    lda (src),y                                                       ; 20a9: b1 70       .p
    sta (dst),y                                                       ; 20ab: 91 72       .r
    iny                                                               ; 20ad: c8          .
    bne c20a9                                                         ; 20ae: d0 f9       ..
    inc l0071                                                         ; 20b0: e6 71       .q
    inc l0073                                                         ; 20b2: e6 73       .s
    dex                                                               ; 20b4: ca          .
    bne c20a9                                                         ; 20b5: d0 f2       ..
    rts                                                               ; 20b7: 60          `

sub_c20b8:
    ldx #4                                                            ; 20b8: a2 04       ..
    ldy #0                                                            ; 20ba: a0 00       ..
    tya                                                               ; 20bc: 98          .   ; A=0
    ; Clear 4 pages of memory at the address in dst
c20bd:
    sta (dst),y                                                       ; 20bd: 91 72       .r  ; A=0
    iny                                                               ; 20bf: c8          .
    bne c20bd                                                         ; 20c0: d0 fb       ..
    inc l0073                                                         ; 20c2: e6 73       .s
    dex                                                               ; 20c4: ca          .
    bne c20bd                                                         ; 20c5: d0 f6       ..
    rts                                                               ; 20c7: 60          `

sub_c20c8:
    ldy #0                                                            ; 20c8: a0 00       ..
    ; Set N pages of memory at the address in dst to $20, N being count (0 for 256)
c20ca:
    lda #$20 ; ' '                                                    ; 20ca: a9 20       .
    sta (dst),y                                                       ; 20cc: 91 72       .r
    iny                                                               ; 20ce: c8          .
    bne c20ca                                                         ; 20cf: d0 f9       ..
    inc l0073                                                         ; 20d1: e6 73       .s
    dec count                                                         ; 20d3: c6 74       .t
    bne c20ca                                                         ; 20d5: d0 f3       ..
    rts                                                               ; 20d7: 60          `

sub_c20d8:
    ldy #0                                                            ; 20d8: a0 00       ..
    ; Copy X pages of memory from the address in src to the address in dst
loop_c20da:
    lda (src),y                                                       ; 20da: b1 70       .p
    sta (dst),y                                                       ; 20dc: 91 72       .r
    iny                                                               ; 20de: c8          .
    bne c20e6                                                         ; 20df: d0 05       ..
    inc l0071                                                         ; 20e1: e6 71       .q
    inc l0073                                                         ; 20e3: e6 73       .s
    dex                                                               ; 20e5: ca          .
c20e6:
    bne loop_c20da                                                    ; 20e6: d0 f2       ..
    rts                                                               ; 20e8: 60          `

c20e9:
    lda (src),y                                                       ; 20e9: b1 70       .p
    sta (dst),y                                                       ; 20eb: 91 72       .r
    iny                                                               ; 20ed: c8          .
    bne c20e9                                                         ; 20ee: d0 f9       ..
    inc l0071                                                         ; 20f0: e6 71       .q
    inc l0073                                                         ; 20f2: e6 73       .s
    dex                                                               ; 20f4: ca          .
    bne c20e9                                                         ; 20f5: d0 f2       ..
    rts                                                               ; 20f7: 60          `

sub_c20f8:
    ; Set A to the absolute value of count
    lda count                                                         ; 20f8: a5 74       .t
    bpl return_2                                                      ; 20fa: 10 05       ..
    eor #$ff                                                          ; 20fc: 49 ff       I.
    clc                                                               ; 20fe: 18          .
    adc #1                                                            ; 20ff: 69 01       i.
return_2:
    rts                                                               ; 2101: 60          `

sub_c2102:
    ; Set A to its absolute value, less 1 if it's negative
    cmp #0                                                            ; 2102: c9 00       ..
    bpl return_3                                                      ; 2104: 10 02       ..
    eor #$ff                                                          ; 2106: 49 ff       I.
return_3:
    rts                                                               ; 2108: 60          `

sub_c2109:
    ; Set A to the difference between src and count
    lda src                                                           ; 2109: a5 70       .p
    sec                                                               ; 210b: 38          8
    sbc count                                                         ; 210c: e5 74       .t
    bcs return_4                                                      ; 210e: b0 04       ..
    eor #$ff                                                          ; 2110: 49 ff       I.
    adc #1                                                            ; 2112: 69 01       i.
return_4:
    rts                                                               ; 2114: 60          `

sub_c2115:
    ; Set A to the difference between A and $0a, less 1 if the first is smaller
    sec                                                               ; 2115: 38          8
    sbc #$0a                                                          ; 2116: e9 0a       ..
    bcs return_5                                                      ; 2118: b0 02       ..
    eor #$ff                                                          ; 211a: 49 ff       I.
return_5:
    rts                                                               ; 211c: 60          `

sub_c211d:
    sec                                                               ; 211d: 38          8
    sbc count                                                         ; 211e: e5 74       .t
    bcs return_6                                                      ; 2120: b0 04       ..
    eor #$ff                                                          ; 2122: 49 ff       I.
    ldy #0                                                            ; 2124: a0 00       ..
return_6:
    rts                                                               ; 2126: 60          `

sub_c2127:
    ldy #0                                                            ; 2127: a0 00       ..
    ; Copy X pages of memory from the address in src to the address in dst
c2129:
    lda (src),y                                                       ; 2129: b1 70       .p
    sta (dst),y                                                       ; 212b: 91 72       .r
    dey                                                               ; 212d: 88          .
    bne c2129                                                         ; 212e: d0 f9       ..
    inc l0071                                                         ; 2130: e6 71       .q
    inc l0073                                                         ; 2132: e6 73       .s
    dex                                                               ; 2134: ca          .
    bne c2129                                                         ; 2135: d0 f2       ..
    rts                                                               ; 2137: 60          `

sub_c2138:
    ldy #0                                                            ; 2138: a0 00       ..
    ldx #2                                                            ; 213a: a2 02       ..
    ; Copy 2 pages of memory from l3000 to l0400
c213c:
l213e = c213c+2
    lda l3000,y                                                       ; 213c: b9 00 30    ..0
c213f:
l2141 = c213f+2
    sta l0400,y                                                       ; 213f: 99 00 04    ...
    iny                                                               ; 2142: c8          .
    bne c213c                                                         ; 2143: d0 f7       ..
    inc l213e                                                         ; 2145: ee 3e 21    .>!
    inc l2141                                                         ; 2148: ee 41 21    .A!
    dex                                                               ; 214b: ca          .
    bne c213c                                                         ; 214c: d0 ee       ..
    rts                                                               ; 214e: 60          `

sub_c214f:
    lda #$31 ; '1'                                                    ; 214f: a9 31       .1
    sta l215d                                                         ; 2151: 8d 5d 21    .]!
    lda #$58 ; 'X'                                                    ; 2154: a9 58       .X
    sta l2160                                                         ; 2156: 8d 60 21    .`!
    ldx #0                                                            ; 2159: a2 00       ..
    ; Copy 33 pages of memory from l3100 to l5800
c215b:
l215d = c215b+2
    lda l3100,x                                                       ; 215b: bd 00 31    ..1
c215e:
l2160 = c215e+2
    sta l5800,x                                                       ; 215e: 9d 00 58    ..X
    inx                                                               ; 2161: e8          .
    bne c215b                                                         ; 2162: d0 f7       ..
    inc l215d                                                         ; 2164: ee 5d 21    .]!
    inc l2160                                                         ; 2167: ee 60 21    .`!
    lda l2160                                                         ; 216a: ad 60 21    .`!
    cmp #$79 ; 'y'                                                    ; 216d: c9 79       .y
    bcc c215b                                                         ; 216f: 90 ea       ..
    rts                                                               ; 2171: 60          `

sub_c2172:
    ldx #0                                                            ; 2172: a2 00       ..
    ; Copy 98 pages of memory from l1e00 to l0e00
c2174:
l2176 = c2174+2
    lda l1e00,x                                                       ; 2174: bd 00 1e    ...
c2177:
l2179 = c2177+2
    sta l0e00,x                                                       ; 2177: 9d 00 0e    ...
    inx                                                               ; 217a: e8          .
    bne c2174                                                         ; 217b: d0 f7       ..
    inc l2179                                                         ; 217d: ee 79 21    .y!
    inc l2176                                                         ; 2180: ee 76 21    .v!
    bpl c2174                                                         ; 2183: 10 ef       ..
    rts                                                               ; 2185: 60          `

sub_c2186:
    ldx #0                                                            ; 2186: a2 00       ..
    txa                                                               ; 2188: 8a          .   ; A=0
    ; Clear Y+1 pages of memory at l5800
c2189:
l218b = c2189+2
    sta l5800,x                                                       ; 2189: 9d 00 58    ..X ; A=0
    inx                                                               ; 218c: e8          .
    bne c2189                                                         ; 218d: d0 fa       ..
    inc l218b                                                         ; 218f: ee 8b 21    ..!
    dey                                                               ; 2192: 88          .
    bpl c2189                                                         ; 2193: 10 f4       ..
    rts                                                               ; 2195: 60          `

sub_c2196:
    sta l21a2                                                         ; 2196: 8d a2 21    ..!
    ldy #0                                                            ; 2199: a0 00       ..
    ldx #1                                                            ; 219b: a2 01       ..
c219d:
l219f = c219d+2
    lda l0500,y                                                       ; 219d: b9 00 05    ...
c21a0:
l21a2 = c21a0+2
    sta lff00,y                                                       ; 21a0: 99 00 ff    ...
    iny                                                               ; 21a3: c8          .
    bne c219d                                                         ; 21a4: d0 f7       ..
    inc l219f                                                         ; 21a6: ee 9f 21    ..!
    inc l21a2                                                         ; 21a9: ee a2 21    ..!
    dex                                                               ; 21ac: ca          .
    bpl c219d                                                         ; 21ad: 10 ee       ..
    rts                                                               ; 21af: 60          `

pydis_end:

.assert (c20e9) = $20e9, error, "Assertion failed: c20e9 = $20e9"
.assert (sub_c2038) = $2038, error, "Assertion failed: sub_c2038 = $2038"
.assert (sub_c2042) = $2042, error, "Assertion failed: sub_c2042 = $2042"
.assert (sub_c2050) = $2050, error, "Assertion failed: sub_c2050 = $2050"
.assert (sub_c2057) = $2057, error, "Assertion failed: sub_c2057 = $2057"
.assert (sub_c2061) = $2061, error, "Assertion failed: sub_c2061 = $2061"
.assert (sub_c206d) = $206d, error, "Assertion failed: sub_c206d = $206d"
.assert (sub_c2077) = $2077, error, "Assertion failed: sub_c2077 = $2077"
.assert (sub_c207d) = $207d, error, "Assertion failed: sub_c207d = $207d"
.assert (sub_c2083) = $2083, error, "Assertion failed: sub_c2083 = $2083"
.assert (sub_c2089) = $2089, error, "Assertion failed: sub_c2089 = $2089"
.assert (sub_c208f) = $208f, error, "Assertion failed: sub_c208f = $208f"
.assert (sub_c2099) = $2099, error, "Assertion failed: sub_c2099 = $2099"
.assert (sub_c20a7) = $20a7, error, "Assertion failed: sub_c20a7 = $20a7"
.assert (sub_c20b8) = $20b8, error, "Assertion failed: sub_c20b8 = $20b8"
.assert (sub_c20c8) = $20c8, error, "Assertion failed: sub_c20c8 = $20c8"
.assert (sub_c20d8) = $20d8, error, "Assertion failed: sub_c20d8 = $20d8"
.assert (sub_c20f8) = $20f8, error, "Assertion failed: sub_c20f8 = $20f8"
.assert (sub_c2102) = $2102, error, "Assertion failed: sub_c2102 = $2102"
.assert (sub_c2109) = $2109, error, "Assertion failed: sub_c2109 = $2109"
.assert (sub_c2115) = $2115, error, "Assertion failed: sub_c2115 = $2115"
.assert (sub_c211d) = $211d, error, "Assertion failed: sub_c211d = $211d"
.assert (sub_c2127) = $2127, error, "Assertion failed: sub_c2127 = $2127"
.assert (sub_c2138) = $2138, error, "Assertion failed: sub_c2138 = $2138"
.assert (sub_c214f) = $214f, error, "Assertion failed: sub_c214f = $214f"
.assert (sub_c2172) = $2172, error, "Assertion failed: sub_c2172 = $2172"
.assert (sub_c2186) = $2186, error, "Assertion failed: sub_c2186 = $2186"
.assert (sub_c2196) = $2196, error, "Assertion failed: sub_c2196 = $2196"

; Automatically generated labels:
;     c203f
;     c204b
;     c205e
;     c2074
;     c2095
;     c20a9
;     c20bd
;     c20ca
;     c20e6
;     c20e9
;     c2129
;     c213c
;     c213f
;     c215b
;     c215e
;     c2174
;     c2177
;     c2189
;     c219d
;     c21a0
;     l0071
;     l0073
;     l0400
;     l0500
;     l0e00
;     l1e00
;     l213e
;     l2141
;     l215d
;     l2160
;     l2176
;     l2179
;     l218b
;     l219f
;     l21a2
;     l3000
;     l3100
;     l5800
;     lff00
;     lffee
;     loop_c20da
;     return_1
;     return_2
;     return_3
;     return_4
;     return_5
;     return_6
;     sub_c2038
;     sub_c2042
;     sub_c2050
;     sub_c2057
;     sub_c2061
;     sub_c206d
;     sub_c2077
;     sub_c207d
;     sub_c2083
;     sub_c2089
;     sub_c208f
;     sub_c2099
;     sub_c20a7
;     sub_c20b8
;     sub_c20c8
;     sub_c20d8
;     sub_c20f8
;     sub_c2102
;     sub_c2109
;     sub_c2115
;     sub_c211d
;     sub_c2127
;     sub_c2138
;     sub_c214f
;     sub_c2172
;     sub_c2186
;     sub_c2196

; Stats:
;
;     Total size (Code + Data) = 432 bytes
;     Code                     = 376 bytes (87%)
;     Data                     = 56 bytes (13%)
;
;     Number of instructions   = 209
;     Number of data bytes     = 0 bytes
;     Number of data words     = 56 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

