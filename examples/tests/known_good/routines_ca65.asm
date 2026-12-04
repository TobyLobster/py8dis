; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
l0000       = $0000
l0001       = $0001
num1        = $0070
num2        = $0071
product_lo  = $0072
product_hi  = $0073
a_lo        = $0074
a_hi        = $0075
b_lo        = $0076
b_hi        = $0077
result      = $0078
l0079       = $0079
l007a       = $007a
l007b       = $007b
dividend    = $007c
l007d       = $007d
divisor     = $007e
n_lo        = $0080
n_hi        = $0081
root        = $0082
rem         = $0083
bin         = $0084
bcd         = $0085
l0086       = $0086
temp        = $0087
src         = $0088
dst         = $008a

; Other
oswrch  = $ffee

    .org $2000

pydis_start:
start:
    jsr c203d                                                         ; 2000: 20 3d 20     =
    jsr sub_c2053                                                     ; 2003: 20 53 20     S
    jsr sub_c207a                                                     ; 2006: 20 7a 20     z
    jsr sub_c2091                                                     ; 2009: 20 91 20     .
    jsr sub_c20bb                                                     ; 200c: 20 bb 20     .
    jsr sub_c20d7                                                     ; 200f: 20 d7 20     .
    jsr sub_c20ea                                                     ; 2012: 20 ea 20     .
    jsr sub_c20fa                                                     ; 2015: 20 fa 20     .
    jsr sub_c2101                                                     ; 2018: 20 01 21     .!
    jsr sub_c2110                                                     ; 201b: 20 10 21     .!
    jsr c2119                                                         ; 201e: 20 19 21     .!
    jsr sub_c2122                                                     ; 2021: 20 22 21     "!
    jsr sub_c2130                                                     ; 2024: 20 30 21     0!
    jsr sub_c213b                                                     ; 2027: 20 3b 21     ;!
    jsr sub_c2148                                                     ; 202a: 20 48 21     H!
    jsr sub_c2153                                                     ; 202d: 20 53 21     S!
    jsr sub_c2171                                                     ; 2030: 20 71 21     q!
    jsr sub_c217f                                                     ; 2033: 20 7f 21     .!
    jsr sub_c2191                                                     ; 2036: 20 91 21     .!
    jsr sub_c219e                                                     ; 2039: 20 9e 21     .!
    rts                                                               ; 203c: 60          `

c203d:
    ; On Entry:
    ;     num1, num2 and product_lo are inputs
    ; Set product (16 bits) to num1 * num2
    lda #0                                                            ; 203d: a9 00       ..
    sta product_hi                                                    ; 203f: 85 73       .s
    ldx #8                                                            ; 2041: a2 08       ..
loop_c2043:
    lsr num1                                                          ; 2043: 46 70       Fp
    bcc c204a                                                         ; 2045: 90 03       ..
    clc                                                               ; 2047: 18          .
    adc num2                                                          ; 2048: 65 71       eq
c204a:
    ror                                                               ; 204a: 6a          j
    ror product_lo                                                    ; 204b: 66 72       fr
    dex                                                               ; 204d: ca          .
    bne loop_c2043                                                    ; 204e: d0 f3       ..
    sta product_hi                                                    ; 2050: 85 73       .s
    rts                                                               ; 2052: 60          `

sub_c2053:
    ; On Entry:
    ;     a, b, l0079 and result are inputs
    ; Set result (32 bits) to a (16 bits) * b (16 bits)
    lda #0                                                            ; 2053: a9 00       ..
    sta l007a                                                         ; 2055: 85 7a       .z
    sta l007b                                                         ; 2057: 85 7b       .{
    ldx #$10                                                          ; 2059: a2 10       ..
loop_c205b:
    lsr b_hi                                                          ; 205b: 46 77       Fw
    ror b_lo                                                          ; 205d: 66 76       fv
    bcc c206e                                                         ; 205f: 90 0d       ..
    ; Add a to l007a (16 bits)
    lda l007a                                                         ; 2061: a5 7a       .z
    clc                                                               ; 2063: 18          .
    adc a_lo                                                          ; 2064: 65 74       et
    sta l007a                                                         ; 2066: 85 7a       .z
    lda l007b                                                         ; 2068: a5 7b       .{
    adc a_hi                                                          ; 206a: 65 75       eu
    sta l007b                                                         ; 206c: 85 7b       .{
c206e:
    ror l007b                                                         ; 206e: 66 7b       f{
    ror l007a                                                         ; 2070: 66 7a       fz
    ror l0079                                                         ; 2072: 66 79       fy
    ror result                                                        ; 2074: 66 78       fx
    dex                                                               ; 2076: ca          .
    bne loop_c205b                                                    ; 2077: d0 e2       ..
    rts                                                               ; 2079: 60          `

sub_c207a:
    ; On Entry:
    ;     dividend, divisor and l007d are inputs
    ; Divide dividend (16 bits) by divisor, giving the quotient in dividend (16 bits)
    ; and the remainder in A
    lda #0                                                            ; 207a: a9 00       ..
    ldx #$10                                                          ; 207c: a2 10       ..
loop_c207e:
    asl dividend                                                      ; 207e: 06 7c       .|
    rol l007d                                                         ; 2080: 26 7d       &}
    rol                                                               ; 2082: 2a          *
    bcs c2089                                                         ; 2083: b0 04       ..
    cmp divisor                                                       ; 2085: c5 7e       .~
    bcc c208d                                                         ; 2087: 90 04       ..
c2089:
    sbc divisor                                                       ; 2089: e5 7e       .~
    inc dividend                                                      ; 208b: e6 7c       .|
c208d:
    dex                                                               ; 208d: ca          .
    bne loop_c207e                                                    ; 208e: d0 ee       ..
    rts                                                               ; 2090: 60          `

sub_c2091:
    ; On Entry:
    ;     n is an input
    ; Set root to the square root of n (16 bits), rounded down
    lda #0                                                            ; 2091: a9 00       ..
    sta root                                                          ; 2093: 85 82       ..
    sta rem                                                           ; 2095: 85 83       ..
    ldx #8                                                            ; 2097: a2 08       ..
loop_c2099:
    sec                                                               ; 2099: 38          8
    lda n_hi                                                          ; 209a: a5 81       ..
    sbc #$40 ; '@'                                                    ; 209c: e9 40       .@
    tay                                                               ; 209e: a8          .
    lda rem                                                           ; 209f: a5 83       ..
    sbc root                                                          ; 20a1: e5 82       ..
    bcc c20a9                                                         ; 20a3: 90 04       ..
    sty n_hi                                                          ; 20a5: 84 81       ..
    sta rem                                                           ; 20a7: 85 83       ..
c20a9:
    rol root                                                          ; 20a9: 26 82       &.
    asl n_lo                                                          ; 20ab: 06 80       ..
    rol n_hi                                                          ; 20ad: 26 81       &.
    rol rem                                                           ; 20af: 26 83       &.
    asl n_lo                                                          ; 20b1: 06 80       ..
    rol n_hi                                                          ; 20b3: 26 81       &.
    rol rem                                                           ; 20b5: 26 83       &.
    dex                                                               ; 20b7: ca          .
    bne loop_c2099                                                    ; 20b8: d0 df       ..
    rts                                                               ; 20ba: 60          `

sub_c20bb:
    ; On Entry:
    ;     bin is an input
    ; Set bcd (16 bits) to bin in binary-coded decimal
    lda #0                                                            ; 20bb: a9 00       ..
    sta bcd                                                           ; 20bd: 85 85       ..
    sta l0086                                                         ; 20bf: 85 86       ..
    ldx #8                                                            ; 20c1: a2 08       ..
    sed                                                               ; 20c3: f8          .
loop_c20c4:
    asl bin                                                           ; 20c4: 06 84       ..
    lda bcd                                                           ; 20c6: a5 85       ..
    adc bcd                                                           ; 20c8: 65 85       e.
    sta bcd                                                           ; 20ca: 85 85       ..
    lda l0086                                                         ; 20cc: a5 86       ..
    adc l0086                                                         ; 20ce: 65 86       e.
    sta l0086                                                         ; 20d0: 85 86       ..
    dex                                                               ; 20d2: ca          .
    bne loop_c20c4                                                    ; 20d3: d0 ef       ..
    cld                                                               ; 20d5: d8          .
    rts                                                               ; 20d6: 60          `

sub_c20d7:
    ; On Entry:
    ;     A is an input
    ; Convert A from binary-coded decimal
    tax                                                               ; 20d7: aa          .
    and #$0f                                                          ; 20d8: 29 0f       ).
    sta temp                                                          ; 20da: 85 87       ..
    txa                                                               ; 20dc: 8a          .
    and #$f0                                                          ; 20dd: 29 f0       ).
    lsr                                                               ; 20df: 4a          J
    sta bcd                                                           ; 20e0: 85 85       ..
    lsr                                                               ; 20e2: 4a          J
    lsr                                                               ; 20e3: 4a          J
    clc                                                               ; 20e4: 18          .   ; Redundant instruction?
    adc bcd                                                           ; 20e5: 65 85       e.
    adc temp                                                          ; 20e7: 65 87       e.
    rts                                                               ; 20e9: 60          `

sub_c20ea:
    ; On Entry:
    ;     num1 and num2 are inputs
    ; Set A to num1 * num2 / 256, rounded down
    lda #0                                                            ; 20ea: a9 00       ..
    ldx #8                                                            ; 20ec: a2 08       ..
loop_c20ee:
    lsr num1                                                          ; 20ee: 46 70       Fp
    bcc c20f5                                                         ; 20f0: 90 03       ..
    clc                                                               ; 20f2: 18          .
    adc num2                                                          ; 20f3: 65 71       eq
c20f5:
    ror                                                               ; 20f5: 6a          j
    dex                                                               ; 20f6: ca          .
    bne loop_c20ee                                                    ; 20f7: d0 f5       ..
    rts                                                               ; 20f9: 60          `

sub_c20fa:
    ; On Entry:
    ;     A is an input
    asl                                                               ; 20fa: 0a          .
    adc #1                                                            ; 20fb: 69 01       i.
    jsr oswrch                                                        ; 20fd: 20 ee ff     ..
    rts                                                               ; 2100: 60          `

sub_c2101:
    ; On Entry:
    ;     num1 and num2 are inputs
    ; On Exit:
    ;     X: 0
    lda #0                                                            ; 2101: a9 00       ..
    ldx #8                                                            ; 2103: a2 08       ..
loop_c2105:
    lsr num1                                                          ; 2105: 46 70       Fp
    bcc c210c                                                         ; 2107: 90 03       ..
    clc                                                               ; 2109: 18          .
    adc num2                                                          ; 210a: 65 71       eq
c210c:
    dex                                                               ; 210c: ca          .
    bne loop_c2105                                                    ; 210d: d0 f6       ..
    rts                                                               ; 210f: 60          `

sub_c2110:
    ; On Entry:
    ;     X: 0
    ;     A is an input
    ;     dst and dst+1 are inputs
    ; Set X bytes at the address in dst to A
    ; Set 256 bytes of memory
    ldy #0                                                            ; 2110: a0 00       ..
loop_c2112:
    sta (dst),y                                                       ; 2112: 91 8a       ..
    iny                                                               ; 2114: c8          .
    dex                                                               ; 2115: ca          .
    bne loop_c2112                                                    ; 2116: d0 fa       ..
    rts                                                               ; 2118: 60          `

c2119:
    ; On Entry:
    ;     Y is an input
    ;     dst, dst+1, src and src+1 are inputs
    ; Copy Y bytes from the address in src to the address in dst
    dey                                                               ; 2119: 88          .
    lda (src),y                                                       ; 211a: b1 88       ..
    sta (dst),y                                                       ; 211c: 91 8a       ..
    tya                                                               ; 211e: 98          .
    bne c2119                                                         ; 211f: d0 f8       ..
    rts                                                               ; 2121: 60          `

sub_c2122:
    ; On Entry:
    ;     product_lo, src and src+1 are inputs
    ; On Exit:
    ;     X: 0
    ; Set product (16 bits) to the byte at src * the byte at src+1
    ldy #0                                                            ; 2122: a0 00       ..
    lda (src),y                                                       ; 2124: b1 88       ..
    sta num1                                                          ; 2126: 85 70       .p
    iny                                                               ; 2128: c8          .   ; Y=1
    lda (src),y                                                       ; 2129: b1 88       ..
    sta num2                                                          ; 212b: 85 71       .q
    jmp c203d                                                         ; 212d: 4c 3d 20    L=

sub_c2130:
    ; On Entry:
    ;     a and b are inputs
    ; On Exit:
    ;     X and Y are preserved
    ; Compare a (16 bits) with b (16 bits): the carry set if a >= b, the zero flag if
    ; they're the same
    lda a_hi                                                          ; 2130: a5 75       .u
    cmp b_hi                                                          ; 2132: c5 77       .w
    bne return_1                                                      ; 2134: d0 04       ..
    lda a_lo                                                          ; 2136: a5 74       .t
    cmp b_lo                                                          ; 2138: c5 76       .v
return_1:
    rts                                                               ; 213a: 60          `

sub_c213b:
    ; On Entry:
    ;     X: 0
    ;     Y is an input
    ;     l0000 and l0001 are inputs
    lda l0001,x                                                       ; 213b: b5 01       ..  ; Offset X=0
    cmp l0001,y                                                       ; 213d: d9 01 00    ...
    bne return_2                                                      ; 2140: d0 05       ..
    lda l0000,x                                                       ; 2142: b5 00       ..
    cmp l0000,y                                                       ; 2144: d9 00 00    ...
return_2:
    rts                                                               ; 2147: 60          `

sub_c2148:
    ; On Entry:
    ;     num1, num2, rem and temp are inputs
    lda num1                                                          ; 2148: a5 70       .p
    cmp num2                                                          ; 214a: c5 71       .q
    bne return_3                                                      ; 214c: d0 04       ..
    lda temp                                                          ; 214e: a5 87       ..
    cmp rem                                                           ; 2150: c5 83       ..
return_3:
    rts                                                               ; 2152: 60          `

sub_c2153:
    ; On Entry:
    ;     num1, num2 and product_lo are inputs
    ; Set product (16 bits) to num1 * num2 (signed)
    lda num1                                                          ; 2153: a5 70       .p
    sta temp                                                          ; 2155: 85 87       ..
    jsr c203d                                                         ; 2157: 20 3d 20     =
    lda temp                                                          ; 215a: a5 87       ..
    bpl c2165                                                         ; 215c: 10 07       ..
    sec                                                               ; 215e: 38          8
    lda product_hi                                                    ; 215f: a5 73       .s
    sbc num2                                                          ; 2161: e5 71       .q
    sta product_hi                                                    ; 2163: 85 73       .s
c2165:
    lda num2                                                          ; 2165: a5 71       .q
    bpl return_4                                                      ; 2167: 10 07       ..
    sec                                                               ; 2169: 38          8
    lda product_hi                                                    ; 216a: a5 73       .s
    sbc temp                                                          ; 216c: e5 87       ..
    sta product_hi                                                    ; 216e: 85 73       .s
return_4:
    rts                                                               ; 2170: 60          `

sub_c2171:
    ; On Entry:
    ;     a is an input
    ; Negate a (16 bits)
    sec                                                               ; 2171: 38          8
    lda #0                                                            ; 2172: a9 00       ..
    sbc a_lo                                                          ; 2174: e5 74       .t
    sta a_lo                                                          ; 2176: 85 74       .t
    lda #0                                                            ; 2178: a9 00       ..
    sbc a_hi                                                          ; 217a: e5 75       .u
    sta a_hi                                                          ; 217c: 85 75       .u
    rts                                                               ; 217e: 60          `

sub_c217f:
    ; On Entry:
    ;     b is an input
    ; Set b (16 bits) to its absolute value
    lda b_hi                                                          ; 217f: a5 77       .w
    bpl return_5                                                      ; 2181: 10 0d       ..
    ; Negate b (16 bits)
    sec                                                               ; 2183: 38          8
    lda #0                                                            ; 2184: a9 00       ..
    sbc b_lo                                                          ; 2186: e5 76       .v
    sta b_lo                                                          ; 2188: 85 76       .v
    lda #0                                                            ; 218a: a9 00       ..
    sbc b_hi                                                          ; 218c: e5 77       .w
    sta b_hi                                                          ; 218e: 85 77       .w
return_5:
    rts                                                               ; 2190: 60          `

sub_c2191:
    ; On Entry:
    ;     a and b are inputs
    ; Set the carry if a (16 bits) >= b (16 bits)
    ; Compare a (16 bits) with b (16 bits) (signed): the N flag set if a < b
    lda a_lo                                                          ; 2191: a5 74       .t
    cmp b_lo                                                          ; 2193: c5 76       .v
    lda a_hi                                                          ; 2195: a5 75       .u
    sbc b_hi                                                          ; 2197: e5 77       .w
    bvc return_6                                                      ; 2199: 50 02       P.
    eor #$80                                                          ; 219b: 49 80       I.
return_6:
    rts                                                               ; 219d: 60          `

sub_c219e:
    ; On Entry:
    ;     l0079, l007a, l007b and result are inputs
    ; Negate result (32 bits, high byte first)
    sec                                                               ; 219e: 38          8
    lda #0                                                            ; 219f: a9 00       ..
    sbc l007b                                                         ; 21a1: e5 7b       .{
    sta l007b                                                         ; 21a3: 85 7b       .{
    lda #0                                                            ; 21a5: a9 00       ..
    sbc l007a                                                         ; 21a7: e5 7a       .z
    sta l007a                                                         ; 21a9: 85 7a       .z
    lda #0                                                            ; 21ab: a9 00       ..
    sbc l0079                                                         ; 21ad: e5 79       .y
    sta l0079                                                         ; 21af: 85 79       .y
    lda #0                                                            ; 21b1: a9 00       ..
    sbc result                                                        ; 21b3: e5 78       .x
    sta result                                                        ; 21b5: 85 78       .x
    rts                                                               ; 21b7: 60          `

pydis_end:


; Automatically generated labels:
;     c203d
;     c204a
;     c206e
;     c2089
;     c208d
;     c20a9
;     c20f5
;     c210c
;     c2119
;     c2165
;     l0000
;     l0001
;     l0079
;     l007a
;     l007b
;     l007d
;     l0086
;     loop_c2043
;     loop_c205b
;     loop_c207e
;     loop_c2099
;     loop_c20c4
;     loop_c20ee
;     loop_c2105
;     loop_c2112
;     return_1
;     return_2
;     return_3
;     return_4
;     return_5
;     return_6
;     sub_c2053
;     sub_c207a
;     sub_c2091
;     sub_c20bb
;     sub_c20d7
;     sub_c20ea
;     sub_c20fa
;     sub_c2101
;     sub_c2110
;     sub_c2122
;     sub_c2130
;     sub_c213b
;     sub_c2148
;     sub_c2153
;     sub_c2171
;     sub_c217f
;     sub_c2191
;     sub_c219e

; Stats:
;
;     Total size (Code + Data) = 440 bytes
;     Code                     = 440 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 235
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

