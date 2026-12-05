// Memory locations

// Zero page ($0000-$00ff)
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
count       = $008c

// Other
buffer  = $0400
oswrch  = $ffee

    * = $2000

pydis_start
start
    // Set product (16 bits) to num1 * num2
    jsr multiply_num1_by_num2                                         // 2000: 20 4a 20     J
    // Set result (32 bits) to a (16 bits) * b (16 bits)
    jsr multiply_a_by_b                                               // 2003: 20 60 20     `
    // Divide dividend (16 bits) by divisor, giving the quotient in dividend (16 bits)
    // and the remainder in A
    jsr divide_dividend_by_divisor                                    // 2006: 20 87 20     .
    // Set root to the square root of n (16 bits), rounded down
    jsr square_root_n                                                 // 2009: 20 9e 20     .
    // Set bcd (16 bits) to bin in binary-coded decimal
    jsr bin_to_bcd                                                    // 200c: 20 c8 20     .
    // Convert A from binary-coded decimal
    jsr a_from_bcd                                                    // 200f: 20 e4 20     .
    // Set A to num1 * num2 / 256, rounded down
    jsr multiply_num1_by_num2_high                                    // 2012: 20 f7 20     .
    jsr sub_c2107                                                     // 2015: 20 07 21     .!
    jsr sub_c210e                                                     // 2018: 20 0e 21     .!
    ldx #$10                                                          // 201b: a2 10       ..
    lda #$20 // ' '                                                   // 201d: a9 20       .
    // Set $10 bytes at the address in dst to $20
    jsr fill_bytes                                                    // 201f: 20 1d 21     .!
    // Copy Y bytes from the address in src to the address in dst
    jsr copy_bytes                                                    // 2022: 20 26 21     &!
    // Set product (16 bits) to the byte at src * the byte at src+1
    jsr multiply                                                      // 2025: 20 2f 21     /!
    // Compare a (16 bits) with b (16 bits): the carry set if a >= b, the zero flag if
    // they're the same
    jsr compare_a_with_b                                              // 2028: 20 3d 21     =!
    jsr sub_c2148                                                     // 202b: 20 48 21     H!
    jsr sub_c2155                                                     // 202e: 20 55 21     U!
    // Set product (16 bits) to num1 * num2 (signed)
    jsr signed_multiply_num1_by_num2                                  // 2031: 20 60 21     `!
    // Negate a (16 bits)
    jsr negate_a                                                      // 2034: 20 7e 21     ~!
    // Set b (16 bits) to its absolute value
    jsr abs_b                                                         // 2037: 20 8c 21     .!
    // Set the carry if a (16 bits) >= b (16 bits)
    // Compare a (16 bits) with b (16 bits) (signed): the N flag set if a < b
    jsr signed_compare_a_with_b                                       // 203a: 20 9e 21     .!
    jsr sub_c21ab                                                     // 203d: 20 ab 21     .!
    jsr sub_c21c5                                                     // 2040: 20 c5 21     .!
    jsr sub_c21e4                                                     // 2043: 20 e4 21     .!
    // Write A in decimal at buffer+count, adding the number of characters to count
    jsr write_a_in_decimal                                            // 2046: 20 fb 21     .!
    rts                                                               // 2049: 60          `

multiply_num1_by_num2
    // On Entry:
    //     num1, num2 and product_lo are inputs
    // On Exit:
    //     Y is preserved
    // Set product (16 bits) to num1 * num2
    lda #0                                                            // 204a: a9 00       ..
    sta product_hi                                                    // 204c: 85 73       .s
    ldx #8                                                            // 204e: a2 08       ..
loop_c2050
    lsr num1                                                          // 2050: 46 70       Fp
    bcc c2057                                                         // 2052: 90 03       ..
    clc                                                               // 2054: 18          .
    adc num2                                                          // 2055: 65 71       eq
c2057
    ror                                                               // 2057: 6a          j
    ror product_lo                                                    // 2058: 66 72       fr
    dex                                                               // 205a: ca          .
    bne loop_c2050                                                    // 205b: d0 f3       ..
    sta product_hi                                                    // 205d: 85 73       .s
    rts                                                               // 205f: 60          `

multiply_a_by_b
    // On Entry:
    //     a, b, l0079 and result are inputs
    // Set result (32 bits) to a (16 bits) * b (16 bits)
    lda #0                                                            // 2060: a9 00       ..
    sta l007a                                                         // 2062: 85 7a       .z
    sta l007b                                                         // 2064: 85 7b       .{
    ldx #$10                                                          // 2066: a2 10       ..
loop_c2068
    lsr b_hi                                                          // 2068: 46 77       Fw
    ror b_lo                                                          // 206a: 66 76       fv
    bcc c207b                                                         // 206c: 90 0d       ..
    // Add a to l007a (16 bits)
    lda l007a                                                         // 206e: a5 7a       .z
    clc                                                               // 2070: 18          .
    adc a_lo                                                          // 2071: 65 74       et
    sta l007a                                                         // 2073: 85 7a       .z
    lda l007b                                                         // 2075: a5 7b       .{
    adc a_hi                                                          // 2077: 65 75       eu
    sta l007b                                                         // 2079: 85 7b       .{
c207b
    ror l007b                                                         // 207b: 66 7b       f{
    ror l007a                                                         // 207d: 66 7a       fz
    ror l0079                                                         // 207f: 66 79       fy
    ror result                                                        // 2081: 66 78       fx
    dex                                                               // 2083: ca          .
    bne loop_c2068                                                    // 2084: d0 e2       ..
    rts                                                               // 2086: 60          `

divide_dividend_by_divisor
    // On Entry:
    //     dividend, divisor and l007d are inputs
    // Divide dividend (16 bits) by divisor, giving the quotient in dividend (16 bits)
    // and the remainder in A
    lda #0                                                            // 2087: a9 00       ..
    ldx #$10                                                          // 2089: a2 10       ..
loop_c208b
    asl dividend                                                      // 208b: 06 7c       .|
    rol l007d                                                         // 208d: 26 7d       &}
    rol                                                               // 208f: 2a          *
    bcs c2096                                                         // 2090: b0 04       ..
    cmp divisor                                                       // 2092: c5 7e       .~
    bcc c209a                                                         // 2094: 90 04       ..
c2096
    sbc divisor                                                       // 2096: e5 7e       .~
    inc dividend                                                      // 2098: e6 7c       .|
c209a
    dex                                                               // 209a: ca          .
    bne loop_c208b                                                    // 209b: d0 ee       ..
    rts                                                               // 209d: 60          `

square_root_n
    // On Entry:
    //     n is an input
    // Set root to the square root of n (16 bits), rounded down
    lda #0                                                            // 209e: a9 00       ..
    sta root                                                          // 20a0: 85 82       ..
    sta rem                                                           // 20a2: 85 83       ..
    ldx #8                                                            // 20a4: a2 08       ..
loop_c20a6
    sec                                                               // 20a6: 38          8
    lda n_hi                                                          // 20a7: a5 81       ..
    sbc #$40 // '@'                                                   // 20a9: e9 40       .@
    tay                                                               // 20ab: a8          .
    lda rem                                                           // 20ac: a5 83       ..
    sbc root                                                          // 20ae: e5 82       ..
    bcc c20b6                                                         // 20b0: 90 04       ..
    sty n_hi                                                          // 20b2: 84 81       ..
    sta rem                                                           // 20b4: 85 83       ..
c20b6
    rol root                                                          // 20b6: 26 82       &.
    asl n_lo                                                          // 20b8: 06 80       ..
    rol n_hi                                                          // 20ba: 26 81       &.
    rol rem                                                           // 20bc: 26 83       &.
    asl n_lo                                                          // 20be: 06 80       ..
    rol n_hi                                                          // 20c0: 26 81       &.
    rol rem                                                           // 20c2: 26 83       &.
    dex                                                               // 20c4: ca          .
    bne loop_c20a6                                                    // 20c5: d0 df       ..
    rts                                                               // 20c7: 60          `

bin_to_bcd
    // On Entry:
    //     bin is an input
    // Set bcd (16 bits) to bin in binary-coded decimal
    lda #0                                                            // 20c8: a9 00       ..
    sta bcd                                                           // 20ca: 85 85       ..
    sta l0086                                                         // 20cc: 85 86       ..
    ldx #8                                                            // 20ce: a2 08       ..
    sed                                                               // 20d0: f8          .
loop_c20d1
    asl bin                                                           // 20d1: 06 84       ..
    lda bcd                                                           // 20d3: a5 85       ..
    adc bcd                                                           // 20d5: 65 85       e.
    sta bcd                                                           // 20d7: 85 85       ..
    lda l0086                                                         // 20d9: a5 86       ..
    adc l0086                                                         // 20db: 65 86       e.
    sta l0086                                                         // 20dd: 85 86       ..
    dex                                                               // 20df: ca          .
    bne loop_c20d1                                                    // 20e0: d0 ef       ..
    cld                                                               // 20e2: d8          .
    rts                                                               // 20e3: 60          `

a_from_bcd
    // On Entry:
    //     A is an input
    // Convert A from binary-coded decimal
    tax                                                               // 20e4: aa          .
    and #$0f                                                          // 20e5: 29 0f       ).
    sta temp                                                          // 20e7: 85 87       ..
    txa                                                               // 20e9: 8a          .
    and #$f0                                                          // 20ea: 29 f0       ).
    lsr                                                               // 20ec: 4a          J
    sta bcd                                                           // 20ed: 85 85       ..
    lsr                                                               // 20ef: 4a          J
    lsr                                                               // 20f0: 4a          J
    clc                                                               // 20f1: 18          .   // Redundant instruction?
    adc bcd                                                           // 20f2: 65 85       e.
    adc temp                                                          // 20f4: 65 87       e.
    rts                                                               // 20f6: 60          `

multiply_num1_by_num2_high
    // On Entry:
    //     num1 and num2 are inputs
    // Set A to num1 * num2 / 256, rounded down
    lda #0                                                            // 20f7: a9 00       ..
    ldx #8                                                            // 20f9: a2 08       ..
loop_c20fb
    lsr num1                                                          // 20fb: 46 70       Fp
    bcc c2102                                                         // 20fd: 90 03       ..
    clc                                                               // 20ff: 18          .
    adc num2                                                          // 2100: 65 71       eq
c2102
    ror                                                               // 2102: 6a          j
    dex                                                               // 2103: ca          .
    bne loop_c20fb                                                    // 2104: d0 f5       ..
    rts                                                               // 2106: 60          `

sub_c2107
    // On Entry:
    //     A is an input
    asl                                                               // 2107: 0a          .
    adc #1                                                            // 2108: 69 01       i.
    jsr oswrch                                                        // 210a: 20 ee ff     ..
    rts                                                               // 210d: 60          `

sub_c210e
    // On Entry:
    //     num1 and num2 are inputs
    lda #0                                                            // 210e: a9 00       ..
    ldx #8                                                            // 2110: a2 08       ..
loop_c2112
    lsr num1                                                          // 2112: 46 70       Fp
    bcc c2119                                                         // 2114: 90 03       ..
    clc                                                               // 2116: 18          .
    adc num2                                                          // 2117: 65 71       eq
c2119
    dex                                                               // 2119: ca          .
    bne loop_c2112                                                    // 211a: d0 f6       ..
    rts                                                               // 211c: 60          `

fill_bytes
    // On Entry:
    //     A: $20
    //     X: $10
    //     dst and dst+1 are inputs
    // Set X bytes at the address in dst to A
    // Set 16 bytes of memory to 32
    ldy #0                                                            // 211d: a0 00       ..
loop_c211f
    sta (dst),y                                                       // 211f: 91 8a       ..  // A=$20
    iny                                                               // 2121: c8          .
    dex                                                               // 2122: ca          .
    bne loop_c211f                                                    // 2123: d0 fa       ..
    rts                                                               // 2125: 60          `

copy_bytes
    // On Entry:
    //     Y is an input
    //     dst, dst+1, src and src+1 are inputs
    // Copy Y bytes from the address in src to the address in dst
    dey                                                               // 2126: 88          .
    lda (src),y                                                       // 2127: b1 88       ..
    sta (dst),y                                                       // 2129: 91 8a       ..
    tya                                                               // 212b: 98          .
    bne copy_bytes                                                    // 212c: d0 f8       ..
    rts                                                               // 212e: 60          `

multiply
    // On Entry:
    //     product_lo, src and src+1 are inputs
    // On Exit:
    //     X: 0
    // Set product (16 bits) to the byte at src * the byte at src+1
    ldy #0                                                            // 212f: a0 00       ..
    lda (src),y                                                       // 2131: b1 88       ..
    sta num1                                                          // 2133: 85 70       .p
    iny                                                               // 2135: c8          .   // Y=1
    lda (src),y                                                       // 2136: b1 88       ..
    sta num2                                                          // 2138: 85 71       .q
    jmp multiply_num1_by_num2                                         // 213a: 4c 4a 20    LJ

compare_a_with_b
    // On Entry:
    //     a and b are inputs
    // On Exit:
    //     X and Y are preserved
    // Compare a (16 bits) with b (16 bits): the carry set if a >= b, the zero flag if
    // they're the same
    lda a_hi                                                          // 213d: a5 75       .u
    cmp b_hi                                                          // 213f: c5 77       .w
    bne return_1                                                      // 2141: d0 04       ..
    lda a_lo                                                          // 2143: a5 74       .t
    cmp b_lo                                                          // 2145: c5 76       .v
return_1
    rts                                                               // 2147: 60          `

sub_c2148
    // On Entry:
    //     X: 0
    //     Y is an input
    //     l0000 and l0001 are inputs
    // On Exit:
    //     Y is preserved
    lda l0001,x                                                       // 2148: b5 01       ..  // Offset X=0
    cmp l0001,y                                                       // 214a: d9 01 00    ...
    bne return_2                                                      // 214d: d0 05       ..
    lda l0000,x                                                       // 214f: b5 00       ..
    cmp l0000,y                                                       // 2151: d9 00 00    ...
return_2
    rts                                                               // 2154: 60          `

sub_c2155
    // On Entry:
    //     num1, num2, rem and temp are inputs
    // On Exit:
    //     Y is preserved
    lda num1                                                          // 2155: a5 70       .p
    cmp num2                                                          // 2157: c5 71       .q
    bne return_3                                                      // 2159: d0 04       ..
    lda temp                                                          // 215b: a5 87       ..
    cmp rem                                                           // 215d: c5 83       ..
return_3
    rts                                                               // 215f: 60          `

signed_multiply_num1_by_num2
    // On Entry:
    //     num1, num2 and product_lo are inputs
    // On Exit:
    //     Y is preserved
    // Set product (16 bits) to num1 * num2 (signed)
    lda num1                                                          // 2160: a5 70       .p
    sta temp                                                          // 2162: 85 87       ..
    // Set product (16 bits) to num1 * num2
    jsr multiply_num1_by_num2                                         // 2164: 20 4a 20     J
    lda temp                                                          // 2167: a5 87       ..
    bpl c2172                                                         // 2169: 10 07       ..
    sec                                                               // 216b: 38          8
    lda product_hi                                                    // 216c: a5 73       .s
    sbc num2                                                          // 216e: e5 71       .q
    sta product_hi                                                    // 2170: 85 73       .s
c2172
    lda num2                                                          // 2172: a5 71       .q
    bpl return_4                                                      // 2174: 10 07       ..
    sec                                                               // 2176: 38          8
    lda product_hi                                                    // 2177: a5 73       .s
    sbc temp                                                          // 2179: e5 87       ..
    sta product_hi                                                    // 217b: 85 73       .s
return_4
    rts                                                               // 217d: 60          `

negate_a
    // On Entry:
    //     a is an input
    // On Exit:
    //     Y is preserved
    // Negate a (16 bits)
    sec                                                               // 217e: 38          8
    lda #0                                                            // 217f: a9 00       ..
    sbc a_lo                                                          // 2181: e5 74       .t
    sta a_lo                                                          // 2183: 85 74       .t
    lda #0                                                            // 2185: a9 00       ..
    sbc a_hi                                                          // 2187: e5 75       .u
    sta a_hi                                                          // 2189: 85 75       .u
    rts                                                               // 218b: 60          `

abs_b
    // On Entry:
    //     b is an input
    // On Exit:
    //     Y is preserved
    // Set b (16 bits) to its absolute value
    lda b_hi                                                          // 218c: a5 77       .w
    bpl return_5                                                      // 218e: 10 0d       ..
    // Negate b (16 bits)
    sec                                                               // 2190: 38          8
    lda #0                                                            // 2191: a9 00       ..
    sbc b_lo                                                          // 2193: e5 76       .v
    sta b_lo                                                          // 2195: 85 76       .v
    lda #0                                                            // 2197: a9 00       ..
    sbc b_hi                                                          // 2199: e5 77       .w
    sta b_hi                                                          // 219b: 85 77       .w
return_5
    rts                                                               // 219d: 60          `

signed_compare_a_with_b
    // On Entry:
    //     a and b are inputs
    // On Exit:
    //     Y is preserved
    // Set the carry if a (16 bits) >= b (16 bits)
    // Compare a (16 bits) with b (16 bits) (signed): the N flag set if a < b
    lda a_lo                                                          // 219e: a5 74       .t
    cmp b_lo                                                          // 21a0: c5 76       .v
    lda a_hi                                                          // 21a2: a5 75       .u
    sbc b_hi                                                          // 21a4: e5 77       .w
    bvc return_6                                                      // 21a6: 50 02       P.
    eor #$80                                                          // 21a8: 49 80       I.
return_6
    rts                                                               // 21aa: 60          `

sub_c21ab
    // On Entry:
    //     l0079, l007a, l007b and result are inputs
    // On Exit:
    //     Y is preserved
    // Negate result (32 bits, high byte first)
    sec                                                               // 21ab: 38          8
    lda #0                                                            // 21ac: a9 00       ..
    sbc l007b                                                         // 21ae: e5 7b       .{
    sta l007b                                                         // 21b0: 85 7b       .{
    lda #0                                                            // 21b2: a9 00       ..
    sbc l007a                                                         // 21b4: e5 7a       .z
    sta l007a                                                         // 21b6: 85 7a       .z
    lda #0                                                            // 21b8: a9 00       ..
    sbc l0079                                                         // 21ba: e5 79       .y
    sta l0079                                                         // 21bc: 85 79       .y
    lda #0                                                            // 21be: a9 00       ..
    sbc result                                                        // 21c0: e5 78       .x
    sta result                                                        // 21c2: 85 78       .x
    rts                                                               // 21c4: 60          `

sub_c21c5
    // On Entry:
    //     b, l0079 and result are inputs
    // On Exit:
    //     Y is preserved
    // Set b (16 bits) to its absolute value
    lda b_hi                                                          // 21c5: a5 77       .w
    bpl c21d6                                                         // 21c7: 10 0d       ..
    // Negate b (16 bits)
    sec                                                               // 21c9: 38          8
    lda #0                                                            // 21ca: a9 00       ..
    sbc b_lo                                                          // 21cc: e5 76       .v
    sta b_lo                                                          // 21ce: 85 76       .v
    lda #0                                                            // 21d0: a9 00       ..
    sbc b_hi                                                          // 21d2: e5 77       .w
    sta b_hi                                                          // 21d4: 85 77       .w
c21d6
    // Add b to result (16 bits)
    clc                                                               // 21d6: 18          .
    lda result                                                        // 21d7: a5 78       .x
    adc b_lo                                                          // 21d9: 65 76       ev
    sta result                                                        // 21db: 85 78       .x
    lda l0079                                                         // 21dd: a5 79       .y
    adc b_hi                                                          // 21df: 65 77       ew
    sta l0079                                                         // 21e1: 85 79       .y
    rts                                                               // 21e3: 60          `

sub_c21e4
    // On Entry:
    //     A and Y are inputs
    //     count is an input
    // Set Y to Y mod A
    sta temp                                                          // 21e4: 85 87       ..
    tya                                                               // 21e6: 98          .
    ldx #$2f // '/'                                                   // 21e7: a2 2f       ./
    sec                                                               // 21e9: 38          8
loop_c21ea
    inx                                                               // 21ea: e8          .
    sbc temp                                                          // 21eb: e5 87       ..
    bcs loop_c21ea                                                    // 21ed: b0 fb       ..
    adc temp                                                          // 21ef: 65 87       e.
    tay                                                               // 21f1: a8          .
    txa                                                               // 21f2: 8a          .
    ldx count                                                         // 21f3: a6 8c       ..
    sta buffer,x                                                      // 21f5: 9d 00 04    ...
    inc count                                                         // 21f8: e6 8c       ..
    rts                                                               // 21fa: 60          `

write_a_in_decimal
    // On Entry:
    //     A is an input
    //     count is an input
    // Write A in decimal at buffer+count, adding the number of characters to count
    ldx count                                                         // 21fb: a6 8c       ..
    ldy #$64 // 'd'                                                   // 21fd: a0 64       .d
    jsr sub_c2210                                                     // 21ff: 20 10 22     ."
    ldy #$0a                                                          // 2202: a0 0a       ..
    jsr sub_c2210                                                     // 2204: 20 10 22     ."
    ora #$30 // '0'                                                   // 2207: 09 30       .0
    sta buffer,x                                                      // 2209: 9d 00 04    ...
    inx                                                               // 220c: e8          .
    stx count                                                         // 220d: 86 8c       ..
    rts                                                               // 220f: 60          `

sub_c2210
    // On Entry:
    //     Y: $0a or $64
    //     A and X are inputs
    //     count is an input
    // Set A to A mod Y
    sty temp                                                          // 2210: 84 87       ..
    ldy #$2f // '/'                                                   // 2212: a0 2f       ./
    sec                                                               // 2214: 38          8
loop_c2215
    iny                                                               // 2215: c8          .
    sbc temp                                                          // 2216: e5 87       ..
    bcs loop_c2215                                                    // 2218: b0 fb       ..
    adc temp                                                          // 221a: 65 87       e.
    cpy #$30 // '0'                                                   // 221c: c0 30       .0
    bne c2224                                                         // 221e: d0 04       ..
    cpx count                                                         // 2220: e4 8c       ..
    beq return_7                                                      // 2222: f0 07       ..
c2224
    pha                                                               // 2224: 48          H
    tya                                                               // 2225: 98          .
    sta buffer,x                                                      // 2226: 9d 00 04    ...
    pla                                                               // 2229: 68          h
    inx                                                               // 222a: e8          .
return_7
    rts                                                               // 222b: 60          `

pydis_end


// Automatically generated labels:
//     c2057
//     c207b
//     c2096
//     c209a
//     c20b6
//     c2102
//     c2119
//     c2172
//     c21d6
//     c2224
//     l0000
//     l0001
//     l0079
//     l007a
//     l007b
//     l007d
//     l0086
//     loop_c2050
//     loop_c2068
//     loop_c208b
//     loop_c20a6
//     loop_c20d1
//     loop_c20fb
//     loop_c2112
//     loop_c211f
//     loop_c21ea
//     loop_c2215
//     return_1
//     return_2
//     return_3
//     return_4
//     return_5
//     return_6
//     return_7
//     sub_c2107
//     sub_c210e
//     sub_c2148
//     sub_c2155
//     sub_c21ab
//     sub_c21c5
//     sub_c21e4
//     sub_c2210

// Stats:
//
//     Total size (Code + Data) = 556 bytes
//     Code                     = 556 bytes (100%)
//     Data                     = 0 bytes (0%)
//
//     Number of instructions   = 298
//     Number of data bytes     = 0 bytes
//     Number of data words     = 0 bytes
//     Number of string bytes   = 0 bytes
//     Number of strings        = 0

