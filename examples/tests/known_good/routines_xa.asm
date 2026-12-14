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
text_ptr    = $008d
number      = $008f
l0090       = $0090
str1        = $0091
str2        = $0093
long        = $0095
l0096       = $0096
l0097       = $0097
l0098       = $0098
dvs         = $0099
l009a       = $009a

// Other
buffer  = $0400
oswrch  = $ffee

    * = $2000

pydis_start
start
    // Set product (16 bits) to num1 * num2
    jsr multiply_num1_by_num2                                         // 2000: 20 62 20     b
    // Set result (32 bits) to a (16 bits) * b (16 bits)
    jsr multiply_a_by_b                                               // 2003: 20 78 20     x
    // Divide dividend (16 bits) by divisor, giving the quotient in dividend (16 bits)
    // and the remainder in A
    jsr divide_dividend_by_divisor                                    // 2006: 20 9f 20     .
    // Set root to the square root of n (16 bits), rounded down
    jsr square_root_n                                                 // 2009: 20 b6 20     .
    // Set bcd (16 bits) to bin in binary-coded decimal
    jsr bin_to_bcd                                                    // 200c: 20 e0 20     .
    // Convert A from binary-coded decimal
    jsr a_from_bcd                                                    // 200f: 20 fc 20     .
    // Set A to num1 * num2 / 256, rounded down
    jsr multiply_num1_by_num2_high                                    // 2012: 20 0f 21     .!
    jsr sub_c211f                                                     // 2015: 20 1f 21     .!
    jsr sub_c2126                                                     // 2018: 20 26 21     &!
    ldx #$10                                                          // 201b: a2 10       ..
    lda #$20 // ' '                                                   // 201d: a9 20       .
    // Set $10 bytes at the address in dst to $20
    jsr fill_bytes                                                    // 201f: 20 35 21     5!
    // Copy Y bytes from the address in src to the address in dst
    jsr copy_bytes                                                    // 2022: 20 3e 21     >!
    // Set product (16 bits) to the byte at src * the byte at src+1
    jsr multiply                                                      // 2025: 20 47 21     G!
    // Compare a (16 bits) with b (16 bits): the carry set if a >= b, the zero flag if
    // they're the same
    jsr compare_a_with_b                                              // 2028: 20 55 21     U!
    jsr sub_c2160                                                     // 202b: 20 60 21     `!
    jsr sub_c216d                                                     // 202e: 20 6d 21     m!
    // Set product (16 bits) to num1 * num2 (signed)
    jsr signed_multiply_num1_by_num2                                  // 2031: 20 78 21     x!
    // Negate a (16 bits)
    jsr negate_a                                                      // 2034: 20 96 21     .!
    // Set b (16 bits) to its absolute value
    jsr abs_b                                                         // 2037: 20 a4 21     .!
    // Set the carry if a (16 bits) >= b (16 bits)
    // Compare a (16 bits) with b (16 bits) (signed): the N flag set if a < b
    jsr signed_compare_a_with_b                                       // 203a: 20 b6 21     .!
    jsr sub_c21c3                                                     // 203d: 20 c3 21     .!
    jsr sub_c21dd                                                     // 2040: 20 dd 21     .!
    jsr sub_c21fc                                                     // 2043: 20 fc 21     .!
    // Write A in decimal at buffer+count, adding the number of characters to count
    jsr write_a_in_decimal                                            // 2046: 20 13 22     ."
    // Write A as 2 hex digits (in lower case) at buffer+count, adding the number of
    // characters to count
    jsr write_a_in_hex                                                // 2049: 20 44 22     D"
    // Read a decimal number from the text at text_ptr+Y into number (16 bits), leaving
    // Y at the character after it
    jsr read_decimal_number                                           // 204c: 20 5f 22     _"
    // Set Y to the length of the string at the address in str1 (up to a 0)
    jsr string_length                                                 // 204f: 20 97 22     ."
    // Copy the string at str1+Y, and the CR at its end, to str2+Y
    jsr copy_string                                                   // 2052: 20 a1 22     ."
    // Compare the strings at str1+Y and str2+Y, up to a CR: the zero flag set if
    // they're the same, the carry set if the first isn't less
    jsr compare_strings                                               // 2055: 20 ab 22     ."
    jsr divide_long_by_dvs                                            // 2058: 20 b9 22     ."
    // Set A to A mod 10
    jsr a_mod_10                                                      // 205b: 20 d9 22     ."
    jsr sub_c22e1                                                     // 205e: 20 e1 22     ."
    rts                                                               // 2061: 60          `

multiply_num1_by_num2
    // On Entry:
    //     num1, num2 and product_lo are inputs
    // On Exit:
    //     Y is preserved
    // Set product (16 bits) to num1 * num2
    lda #0                                                            // 2062: a9 00       ..
    sta product_hi                                                    // 2064: 85 73       .s
    ldx #8                                                            // 2066: a2 08       ..
loop_c2068
    lsr num1                                                          // 2068: 46 70       Fp
    bcc c206f                                                         // 206a: 90 03       ..
    clc                                                               // 206c: 18          .
    adc num2                                                          // 206d: 65 71       eq
c206f
    ror                                                               // 206f: 6a          j
    ror product_lo                                                    // 2070: 66 72       fr
    dex                                                               // 2072: ca          .
    bne loop_c2068                                                    // 2073: d0 f3       ..
    sta product_hi                                                    // 2075: 85 73       .s
    rts                                                               // 2077: 60          `

multiply_a_by_b
    // On Entry:
    //     a, b, l0079 and result are inputs
    // Set result (32 bits) to a (16 bits) * b (16 bits)
    lda #0                                                            // 2078: a9 00       ..
    sta l007a                                                         // 207a: 85 7a       .z
    sta l007b                                                         // 207c: 85 7b       .{
    ldx #$10                                                          // 207e: a2 10       ..
loop_c2080
    lsr b_hi                                                          // 2080: 46 77       Fw
    ror b_lo                                                          // 2082: 66 76       fv
    bcc c2093                                                         // 2084: 90 0d       ..
    // Add a to l007a (16 bits)
    lda l007a                                                         // 2086: a5 7a       .z
    clc                                                               // 2088: 18          .
    adc a_lo                                                          // 2089: 65 74       et
    sta l007a                                                         // 208b: 85 7a       .z
    lda l007b                                                         // 208d: a5 7b       .{
    adc a_hi                                                          // 208f: 65 75       eu
    sta l007b                                                         // 2091: 85 7b       .{
c2093
    ror l007b                                                         // 2093: 66 7b       f{
    ror l007a                                                         // 2095: 66 7a       fz
    ror l0079                                                         // 2097: 66 79       fy
    ror result                                                        // 2099: 66 78       fx
    dex                                                               // 209b: ca          .
    bne loop_c2080                                                    // 209c: d0 e2       ..
    rts                                                               // 209e: 60          `

divide_dividend_by_divisor
    // On Entry:
    //     dividend, divisor and l007d are inputs
    // Divide dividend (16 bits) by divisor, giving the quotient in dividend (16 bits)
    // and the remainder in A
    lda #0                                                            // 209f: a9 00       ..
    ldx #$10                                                          // 20a1: a2 10       ..
loop_c20a3
    asl dividend                                                      // 20a3: 06 7c       .|
    rol l007d                                                         // 20a5: 26 7d       &}
    rol                                                               // 20a7: 2a          *
    bcs c20ae                                                         // 20a8: b0 04       ..
    cmp divisor                                                       // 20aa: c5 7e       .~
    bcc c20b2                                                         // 20ac: 90 04       ..
c20ae
    sbc divisor                                                       // 20ae: e5 7e       .~
    inc dividend                                                      // 20b0: e6 7c       .|
c20b2
    dex                                                               // 20b2: ca          .
    bne loop_c20a3                                                    // 20b3: d0 ee       ..
    rts                                                               // 20b5: 60          `

square_root_n
    // On Entry:
    //     n is an input
    // Set root to the square root of n (16 bits), rounded down
    lda #0                                                            // 20b6: a9 00       ..
    sta root                                                          // 20b8: 85 82       ..
    sta rem                                                           // 20ba: 85 83       ..
    ldx #8                                                            // 20bc: a2 08       ..
loop_c20be
    sec                                                               // 20be: 38          8
    lda n_hi                                                          // 20bf: a5 81       ..
    sbc #$40 // '@'                                                   // 20c1: e9 40       .@
    tay                                                               // 20c3: a8          .
    lda rem                                                           // 20c4: a5 83       ..
    sbc root                                                          // 20c6: e5 82       ..
    bcc c20ce                                                         // 20c8: 90 04       ..
    sty n_hi                                                          // 20ca: 84 81       ..
    sta rem                                                           // 20cc: 85 83       ..
c20ce
    rol root                                                          // 20ce: 26 82       &.
    asl n_lo                                                          // 20d0: 06 80       ..
    rol n_hi                                                          // 20d2: 26 81       &.
    rol rem                                                           // 20d4: 26 83       &.
    asl n_lo                                                          // 20d6: 06 80       ..
    rol n_hi                                                          // 20d8: 26 81       &.
    rol rem                                                           // 20da: 26 83       &.
    dex                                                               // 20dc: ca          .
    bne loop_c20be                                                    // 20dd: d0 df       ..
    rts                                                               // 20df: 60          `

bin_to_bcd
    // On Entry:
    //     bin is an input
    // Set bcd (16 bits) to bin in binary-coded decimal
    lda #0                                                            // 20e0: a9 00       ..
    sta bcd                                                           // 20e2: 85 85       ..
    sta l0086                                                         // 20e4: 85 86       ..
    ldx #8                                                            // 20e6: a2 08       ..
    sed                                                               // 20e8: f8          .
loop_c20e9
    asl bin                                                           // 20e9: 06 84       ..
    lda bcd                                                           // 20eb: a5 85       ..
    adc bcd                                                           // 20ed: 65 85       e.
    sta bcd                                                           // 20ef: 85 85       ..
    lda l0086                                                         // 20f1: a5 86       ..
    adc l0086                                                         // 20f3: 65 86       e.
    sta l0086                                                         // 20f5: 85 86       ..
    dex                                                               // 20f7: ca          .
    bne loop_c20e9                                                    // 20f8: d0 ef       ..
    cld                                                               // 20fa: d8          .
    rts                                                               // 20fb: 60          `

a_from_bcd
    // On Entry:
    //     A is an input
    // Convert A from binary-coded decimal
    tax                                                               // 20fc: aa          .
    and #$0f                                                          // 20fd: 29 0f       ).
    sta temp                                                          // 20ff: 85 87       ..
    txa                                                               // 2101: 8a          .
    and #$f0                                                          // 2102: 29 f0       ).
    lsr                                                               // 2104: 4a          J
    sta bcd                                                           // 2105: 85 85       ..
    lsr                                                               // 2107: 4a          J
    lsr                                                               // 2108: 4a          J
    clc                                                               // 2109: 18          .   // Redundant instruction?
    adc bcd                                                           // 210a: 65 85       e.
    adc temp                                                          // 210c: 65 87       e.
    rts                                                               // 210e: 60          `

multiply_num1_by_num2_high
    // On Entry:
    //     num1 and num2 are inputs
    // Set A to num1 * num2 / 256, rounded down
    lda #0                                                            // 210f: a9 00       ..
    ldx #8                                                            // 2111: a2 08       ..
loop_c2113
    lsr num1                                                          // 2113: 46 70       Fp
    bcc c211a                                                         // 2115: 90 03       ..
    clc                                                               // 2117: 18          .
    adc num2                                                          // 2118: 65 71       eq
c211a
    ror                                                               // 211a: 6a          j
    dex                                                               // 211b: ca          .
    bne loop_c2113                                                    // 211c: d0 f5       ..
    rts                                                               // 211e: 60          `

sub_c211f
    // On Entry:
    //     A is an input
    asl                                                               // 211f: 0a          .
    adc #1                                                            // 2120: 69 01       i.
    jsr oswrch                                                        // 2122: 20 ee ff     ..
    rts                                                               // 2125: 60          `

sub_c2126
    // On Entry:
    //     num1 and num2 are inputs
    lda #0                                                            // 2126: a9 00       ..
    ldx #8                                                            // 2128: a2 08       ..
loop_c212a
    lsr num1                                                          // 212a: 46 70       Fp
    bcc c2131                                                         // 212c: 90 03       ..
    clc                                                               // 212e: 18          .
    adc num2                                                          // 212f: 65 71       eq
c2131
    dex                                                               // 2131: ca          .
    bne loop_c212a                                                    // 2132: d0 f6       ..
    rts                                                               // 2134: 60          `

fill_bytes
    // On Entry:
    //     A: $20
    //     X: $10
    //     dst and dst+1 are inputs
    // Set X bytes at the address in dst to A
    ldy #0                                                            // 2135: a0 00       ..
loop_c2137
    sta (dst),y                                                       // 2137: 91 8a       ..  // A=$20
    iny                                                               // 2139: c8          .
    dex                                                               // 213a: ca          .
    bne loop_c2137                                                    // 213b: d0 fa       ..
    rts                                                               // 213d: 60          `

copy_bytes
    // On Entry:
    //     Y is an input
    //     dst, dst+1, src and src+1 are inputs
    // Copy Y bytes from the address in src to the address in dst
    dey                                                               // 213e: 88          .
    lda (src),y                                                       // 213f: b1 88       ..
    sta (dst),y                                                       // 2141: 91 8a       ..
    tya                                                               // 2143: 98          .
    bne copy_bytes                                                    // 2144: d0 f8       ..
    rts                                                               // 2146: 60          `

multiply
    // On Entry:
    //     product_lo, src and src+1 are inputs
    // On Exit:
    //     X: 0
    // Set product (16 bits) to the byte at src * the byte at src+1
    ldy #0                                                            // 2147: a0 00       ..
    lda (src),y                                                       // 2149: b1 88       ..
    sta num1                                                          // 214b: 85 70       .p
    iny                                                               // 214d: c8          .   // Y=1
    lda (src),y                                                       // 214e: b1 88       ..
    sta num2                                                          // 2150: 85 71       .q
    jmp multiply_num1_by_num2                                         // 2152: 4c 62 20    Lb

compare_a_with_b
    // On Entry:
    //     a and b are inputs
    // On Exit:
    //     X and Y are preserved
    // Compare a (16 bits) with b (16 bits): the carry set if a >= b, the zero flag if
    // they're the same
    lda a_hi                                                          // 2155: a5 75       .u
    cmp b_hi                                                          // 2157: c5 77       .w
    bne return_1                                                      // 2159: d0 04       ..
    lda a_lo                                                          // 215b: a5 74       .t
    cmp b_lo                                                          // 215d: c5 76       .v
return_1
    rts                                                               // 215f: 60          `

sub_c2160
    // On Entry:
    //     X: 0
    //     Y is an input
    //     l0000 and l0001 are inputs
    // On Exit:
    //     Y is preserved
    lda l0001,x                                                       // 2160: b5 01       ..  // Offset X=0
    cmp l0001,y                                                       // 2162: d9 01 00    ...
    bne return_2                                                      // 2165: d0 05       ..
    lda l0000,x                                                       // 2167: b5 00       ..
    cmp l0000,y                                                       // 2169: d9 00 00    ...
return_2
    rts                                                               // 216c: 60          `

sub_c216d
    // On Entry:
    //     num1, num2, rem and temp are inputs
    // On Exit:
    //     Y is preserved
    lda num1                                                          // 216d: a5 70       .p
    cmp num2                                                          // 216f: c5 71       .q
    bne return_3                                                      // 2171: d0 04       ..
    lda temp                                                          // 2173: a5 87       ..
    cmp rem                                                           // 2175: c5 83       ..
return_3
    rts                                                               // 2177: 60          `

signed_multiply_num1_by_num2
    // On Entry:
    //     num1, num2 and product_lo are inputs
    // On Exit:
    //     Y is preserved
    // Set product (16 bits) to num1 * num2 (signed)
    lda num1                                                          // 2178: a5 70       .p
    sta temp                                                          // 217a: 85 87       ..
    // Set product (16 bits) to num1 * num2
    jsr multiply_num1_by_num2                                         // 217c: 20 62 20     b
    lda temp                                                          // 217f: a5 87       ..
    bpl c218a                                                         // 2181: 10 07       ..
    sec                                                               // 2183: 38          8
    lda product_hi                                                    // 2184: a5 73       .s
    sbc num2                                                          // 2186: e5 71       .q
    sta product_hi                                                    // 2188: 85 73       .s
c218a
    lda num2                                                          // 218a: a5 71       .q
    bpl return_4                                                      // 218c: 10 07       ..
    sec                                                               // 218e: 38          8
    lda product_hi                                                    // 218f: a5 73       .s
    sbc temp                                                          // 2191: e5 87       ..
    sta product_hi                                                    // 2193: 85 73       .s
return_4
    rts                                                               // 2195: 60          `

negate_a
    // On Entry:
    //     a is an input
    // On Exit:
    //     Y is preserved
    // Negate a (16 bits)
    sec                                                               // 2196: 38          8
    lda #0                                                            // 2197: a9 00       ..
    sbc a_lo                                                          // 2199: e5 74       .t
    sta a_lo                                                          // 219b: 85 74       .t
    lda #0                                                            // 219d: a9 00       ..
    sbc a_hi                                                          // 219f: e5 75       .u
    sta a_hi                                                          // 21a1: 85 75       .u
    rts                                                               // 21a3: 60          `

abs_b
    // On Entry:
    //     b is an input
    // On Exit:
    //     Y is preserved
    // Set b (16 bits) to its absolute value
    lda b_hi                                                          // 21a4: a5 77       .w
    bpl return_5                                                      // 21a6: 10 0d       ..
    // Negate b (16 bits)
    sec                                                               // 21a8: 38          8
    lda #0                                                            // 21a9: a9 00       ..
    sbc b_lo                                                          // 21ab: e5 76       .v
    sta b_lo                                                          // 21ad: 85 76       .v
    lda #0                                                            // 21af: a9 00       ..
    sbc b_hi                                                          // 21b1: e5 77       .w
    sta b_hi                                                          // 21b3: 85 77       .w
return_5
    rts                                                               // 21b5: 60          `

signed_compare_a_with_b
    // On Entry:
    //     a and b are inputs
    // On Exit:
    //     Y is preserved
    // Set the carry if a (16 bits) >= b (16 bits)
    // Compare a (16 bits) with b (16 bits) (signed): the N flag set if a < b
    lda a_lo                                                          // 21b6: a5 74       .t
    cmp b_lo                                                          // 21b8: c5 76       .v
    lda a_hi                                                          // 21ba: a5 75       .u
    sbc b_hi                                                          // 21bc: e5 77       .w
    bvc return_6                                                      // 21be: 50 02       P.
    eor #$80                                                          // 21c0: 49 80       I.
return_6
    rts                                                               // 21c2: 60          `

sub_c21c3
    // On Entry:
    //     l0079, l007a, l007b and result are inputs
    // On Exit:
    //     Y is preserved
    // Negate result (32 bits, high byte first)
    sec                                                               // 21c3: 38          8
    lda #0                                                            // 21c4: a9 00       ..
    sbc l007b                                                         // 21c6: e5 7b       .{
    sta l007b                                                         // 21c8: 85 7b       .{
    lda #0                                                            // 21ca: a9 00       ..
    sbc l007a                                                         // 21cc: e5 7a       .z
    sta l007a                                                         // 21ce: 85 7a       .z
    lda #0                                                            // 21d0: a9 00       ..
    sbc l0079                                                         // 21d2: e5 79       .y
    sta l0079                                                         // 21d4: 85 79       .y
    lda #0                                                            // 21d6: a9 00       ..
    sbc result                                                        // 21d8: e5 78       .x
    sta result                                                        // 21da: 85 78       .x
    rts                                                               // 21dc: 60          `

sub_c21dd
    // On Entry:
    //     b, l0079 and result are inputs
    // On Exit:
    //     Y is preserved
    // Set b (16 bits) to its absolute value
    lda b_hi                                                          // 21dd: a5 77       .w
    bpl c21ee                                                         // 21df: 10 0d       ..
    // Negate b (16 bits)
    sec                                                               // 21e1: 38          8
    lda #0                                                            // 21e2: a9 00       ..
    sbc b_lo                                                          // 21e4: e5 76       .v
    sta b_lo                                                          // 21e6: 85 76       .v
    lda #0                                                            // 21e8: a9 00       ..
    sbc b_hi                                                          // 21ea: e5 77       .w
    sta b_hi                                                          // 21ec: 85 77       .w
c21ee
    // Add b to result (16 bits)
    clc                                                               // 21ee: 18          .
    lda result                                                        // 21ef: a5 78       .x
    adc b_lo                                                          // 21f1: 65 76       ev
    sta result                                                        // 21f3: 85 78       .x
    lda l0079                                                         // 21f5: a5 79       .y
    adc b_hi                                                          // 21f7: 65 77       ew
    sta l0079                                                         // 21f9: 85 79       .y
    rts                                                               // 21fb: 60          `

sub_c21fc
    // On Entry:
    //     A and Y are inputs
    //     count is an input
    // Set Y to Y mod A
    sta temp                                                          // 21fc: 85 87       ..
    tya                                                               // 21fe: 98          .
    ldx #$2f // '/'                                                   // 21ff: a2 2f       ./
    sec                                                               // 2201: 38          8
loop_c2202
    inx                                                               // 2202: e8          .
    sbc temp                                                          // 2203: e5 87       ..
    bcs loop_c2202                                                    // 2205: b0 fb       ..
    adc temp                                                          // 2207: 65 87       e.
    tay                                                               // 2209: a8          .
    txa                                                               // 220a: 8a          .
    ldx count                                                         // 220b: a6 8c       ..
    sta buffer,x                                                      // 220d: 9d 00 04    ...
    inc count                                                         // 2210: e6 8c       ..
    rts                                                               // 2212: 60          `

write_a_in_decimal
    // On Entry:
    //     A is an input
    //     count is an input
    // Write A in decimal at buffer+count, adding the number of characters to count
    ldx count                                                         // 2213: a6 8c       ..
    ldy #$64 // 'd'                                                   // 2215: a0 64       .d
    jsr sub_c2228                                                     // 2217: 20 28 22     ("
    ldy #$0a                                                          // 221a: a0 0a       ..
    jsr sub_c2228                                                     // 221c: 20 28 22     ("
    ora #$30 // '0'                                                   // 221f: 09 30       .0
    sta buffer,x                                                      // 2221: 9d 00 04    ...
    inx                                                               // 2224: e8          .
    stx count                                                         // 2225: 86 8c       ..
    rts                                                               // 2227: 60          `

sub_c2228
    // On Entry:
    //     Y: $0a or $64
    //     A and X are inputs
    //     count is an input
    // Set A to A mod Y
    sty temp                                                          // 2228: 84 87       ..
    ldy #$2f // '/'                                                   // 222a: a0 2f       ./
    sec                                                               // 222c: 38          8
loop_c222d
    iny                                                               // 222d: c8          .
    sbc temp                                                          // 222e: e5 87       ..
    bcs loop_c222d                                                    // 2230: b0 fb       ..
    adc temp                                                          // 2232: 65 87       e.
    cpy #$30 // '0'                                                   // 2234: c0 30       .0
    bne c223c                                                         // 2236: d0 04       ..
    cpx count                                                         // 2238: e4 8c       ..
    beq return_7                                                      // 223a: f0 07       ..
c223c
    pha                                                               // 223c: 48          H
    tya                                                               // 223d: 98          .
    sta buffer,x                                                      // 223e: 9d 00 04    ...
    pla                                                               // 2241: 68          h
    inx                                                               // 2242: e8          .
return_7
    rts                                                               // 2243: 60          `

write_a_in_hex
    // On Entry:
    //     A is an input
    //     count is an input
    // On Exit:
    //     Y is preserved
    // Write A as 2 hex digits (in lower case) at buffer+count, adding the number of
    // characters to count
    pha                                                               // 2244: 48          H
    lsr                                                               // 2245: 4a          J
    lsr                                                               // 2246: 4a          J
    lsr                                                               // 2247: 4a          J
    lsr                                                               // 2248: 4a          J
    // Write the low 4 bits of A as a hex digit (in lower case) at buffer+count, adding
    // the number of characters to count
    jsr write_hex_digit                                               // 2249: 20 4d 22     M"
    pla                                                               // 224c: 68          h
write_hex_digit
    // On Entry:
    //     A is an input
    //     count is an input
    // On Exit:
    //     Y is preserved
    // Convert the low 4 bits of A to a hex digit ('0' to '9', 'a' to 'f')
    // Write the low 4 bits of A as a hex digit (in lower case) at buffer+count, adding
    // the number of characters to count
    and #$0f                                                          // 224d: 29 0f       ).
    ora #$30 // '0'                                                   // 224f: 09 30       .0
    cmp #$3a // ':'                                                   // 2251: c9 3a       .:
    bcc c2257                                                         // 2253: 90 02       ..
    adc #$26 // '&'                                                   // 2255: 69 26       i&  // Carry is set, so adding 39
c2257
    ldx count                                                         // 2257: a6 8c       ..
    sta buffer,x                                                      // 2259: 9d 00 04    ...
    inc count                                                         // 225c: e6 8c       ..
    rts                                                               // 225e: 60          `

read_decimal_number
    // On Entry:
    //     Y is an input
    //     text_ptr and text_ptr+1 are inputs
    // Read a decimal number from the text at text_ptr+Y into number (16 bits), leaving
    // Y at the character after it
    lda #0                                                            // 225f: a9 00       ..
    sta number                                                        // 2261: 85 8f       ..
    sta l0090                                                         // 2263: 85 90       ..
c2265
    lda (text_ptr),y                                                  // 2265: b1 8d       ..
    sec                                                               // 2267: 38          8
    sbc #$30 // '0'                                                   // 2268: e9 30       .0
    cmp #$0a                                                          // 226a: c9 0a       ..
    bcs return_8                                                      // 226c: b0 28       .(
    pha                                                               // 226e: 48          H
    asl number                                                        // 226f: 06 8f       ..
    rol l0090                                                         // 2271: 26 90       &.
    // Multiply number by 5 (16 bits)
    lda number                                                        // 2273: a5 8f       ..
    ldx l0090                                                         // 2275: a6 90       ..
    asl number                                                        // 2277: 06 8f       ..
    rol l0090                                                         // 2279: 26 90       &.
    asl number                                                        // 227b: 06 8f       ..
    rol l0090                                                         // 227d: 26 90       &.
    clc                                                               // 227f: 18          .
    adc number                                                        // 2280: 65 8f       e.
    sta number                                                        // 2282: 85 8f       ..
    txa                                                               // 2284: 8a          .
    adc l0090                                                         // 2285: 65 90       e.
    sta l0090                                                         // 2287: 85 90       ..
    pla                                                               // 2289: 68          h
    // Add A to number (16 bits)
    clc                                                               // 228a: 18          .
    adc number                                                        // 228b: 65 8f       e.
    sta number                                                        // 228d: 85 8f       ..
    bcc c2293                                                         // 228f: 90 02       ..
    inc l0090                                                         // 2291: e6 90       ..
c2293
    iny                                                               // 2293: c8          .
    bne c2265                                                         // 2294: d0 cf       ..
return_8
    rts                                                               // 2296: 60          `

string_length
    // On Entry:
    //     str1 and str1+1 are inputs
    // Set Y to the length of the string at the address in str1 (up to a 0)
    ldy #0                                                            // 2297: a0 00       ..
    // Search 256 bytes from (str1) for 0
loop_c2299
    lda (str1),y                                                      // 2299: b1 91       ..
    beq return_9                                                      // 229b: f0 03       ..
    iny                                                               // 229d: c8          .
    bne loop_c2299                                                    // 229e: d0 f9       ..
return_9
    rts                                                               // 22a0: 60          `

copy_string
    // On Entry:
    //     Y is an input
    //     str1, str1+1, str2 and str2+1 are inputs
    // Copy the string at str1+Y, and the CR at its end, to str2+Y
    lda (str1),y                                                      // 22a1: b1 91       ..
    sta (str2),y                                                      // 22a3: 91 93       ..
    iny                                                               // 22a5: c8          .
    cmp #$0d                                                          // 22a6: c9 0d       ..
    bne copy_string                                                   // 22a8: d0 f7       ..
    rts                                                               // 22aa: 60          `

compare_strings
    // On Entry:
    //     Y is an input
    //     str1, str1+1, str2 and str2+1 are inputs
    // Compare the strings at str1+Y and str2+Y, up to a CR: the zero flag set if
    // they're the same, the carry set if the first isn't less
    lda (str1),y                                                      // 22ab: b1 91       ..
    cmp (str2),y                                                      // 22ad: d1 93       ..
    bne return_10                                                     // 22af: d0 07       ..
    iny                                                               // 22b1: c8          .
    cmp #$0d                                                          // 22b2: c9 0d       ..
    bne compare_strings                                               // 22b4: d0 f5       ..
    lda #0                                                            // 22b6: a9 00       ..
return_10
    rts                                                               // 22b8: 60          `

divide_long_by_dvs
    // On Entry:
    //     dvs, l0096, l0097, l0098, l009a and long are inputs
    // Divide long (32 bits) by dvs (16 bits), giving the quotient in long (16 bits)
    // and the remainder in l0097 (16 bits), for dvs up to $7fff
    ldy #$10                                                          // 22b9: a0 10       ..
loop_c22bb
    asl long                                                          // 22bb: 06 95       ..
    rol l0096                                                         // 22bd: 26 96       &.
    rol l0097                                                         // 22bf: 26 97       &.
    rol l0098                                                         // 22c1: 26 98       &.
    sec                                                               // 22c3: 38          8
    lda l0097                                                         // 22c4: a5 97       ..
    sbc dvs                                                           // 22c6: e5 99       ..
    tax                                                               // 22c8: aa          .
    lda l0098                                                         // 22c9: a5 98       ..
    sbc l009a                                                         // 22cb: e5 9a       ..
    bcc c22d5                                                         // 22cd: 90 06       ..
    stx l0097                                                         // 22cf: 86 97       ..
    sta l0098                                                         // 22d1: 85 98       ..
    inc long                                                          // 22d3: e6 95       ..
c22d5
    dey                                                               // 22d5: 88          .
    bne loop_c22bb                                                    // 22d6: d0 e3       ..
    rts                                                               // 22d8: 60          `

a_mod_10
    // On Entry:
    //     A is an input
    // Set A to A mod 10
    sec                                                               // 22d9: 38          8
loop_c22da
    sbc #$0a                                                          // 22da: e9 0a       ..
    bcs loop_c22da                                                    // 22dc: b0 fc       ..
    adc #$0a                                                          // 22de: 69 0a       i.
    rts                                                               // 22e0: 60          `

sub_c22e1
    // On Entry:
    //     l0090 and number are inputs
    // Divide number (16 bits) by 10, giving the quotient in number (16 bits) and the
    // remainder in A
    ldx #$10                                                          // 22e1: a2 10       ..
    lda #0                                                            // 22e3: a9 00       ..
loop_c22e5
    asl number                                                        // 22e5: 06 8f       ..
    rol l0090                                                         // 22e7: 26 90       &.
    rol                                                               // 22e9: 2a          *
    cmp #$0a                                                          // 22ea: c9 0a       ..
    bcc c22f2                                                         // 22ec: 90 04       ..
    sbc #$0a                                                          // 22ee: e9 0a       ..
    inc number                                                        // 22f0: e6 8f       ..
c22f2
    dex                                                               // 22f2: ca          .
    bne loop_c22e5                                                    // 22f3: d0 f0       ..
    ora #$30 // '0'                                                   // 22f5: 09 30       .0
    jsr oswrch                                                        // 22f7: 20 ee ff     ..
    rts                                                               // 22fa: 60          `

pydis_end


// Automatically generated labels:
//     c206f
//     c2093
//     c20ae
//     c20b2
//     c20ce
//     c211a
//     c2131
//     c218a
//     c21ee
//     c223c
//     c2257
//     c2265
//     c2293
//     c22d5
//     c22f2
//     l0000
//     l0001
//     l0079
//     l007a
//     l007b
//     l007d
//     l0086
//     l0090
//     l0096
//     l0097
//     l0098
//     l009a
//     loop_c2068
//     loop_c2080
//     loop_c20a3
//     loop_c20be
//     loop_c20e9
//     loop_c2113
//     loop_c212a
//     loop_c2137
//     loop_c2202
//     loop_c222d
//     loop_c2299
//     loop_c22bb
//     loop_c22da
//     loop_c22e5
//     return_1
//     return_10
//     return_2
//     return_3
//     return_4
//     return_5
//     return_6
//     return_7
//     return_8
//     return_9
//     sub_c211f
//     sub_c2126
//     sub_c2160
//     sub_c216d
//     sub_c21c3
//     sub_c21dd
//     sub_c21fc
//     sub_c2228
//     sub_c22e1

// Stats:
//
//     Total size (Code + Data) = 763 bytes
//     Code                     = 763 bytes (100%)
//     Data                     = 0 bytes (0%)
//
//     Number of instructions   = 411
//     Number of data bytes     = 0 bytes
//     Number of data words     = 0 bytes
//     Number of string bytes   = 0 bytes
//     Number of strings        = 0

