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
    jsr multiply_num1_by_num2                                         // 2000: 20 6e 20     n
    // Set result (32 bits) to a (16 bits) * b (16 bits)
    jsr multiply_a_by_b                                               // 2003: 20 84 20     .
    // Divide dividend (16 bits) by divisor, giving the quotient in dividend (16 bits)
    // and the remainder in A
    jsr divide_dividend_by_divisor                                    // 2006: 20 ab 20     .
    // Set root to the square root of n (16 bits), rounded down
    jsr square_root_n                                                 // 2009: 20 c2 20     .
    // Set bcd (16 bits) to bin in binary-coded decimal
    jsr bin_to_bcd                                                    // 200c: 20 ec 20     .
    // Convert A from binary-coded decimal
    jsr a_from_bcd                                                    // 200f: 20 08 21     .!
    // Set A to num1 * num2 / 256, rounded down
    jsr multiply_num1_by_num2_high                                    // 2012: 20 1b 21     .!
    jsr sub_c212b                                                     // 2015: 20 2b 21     +!
    jsr sub_c2132                                                     // 2018: 20 32 21     2!
    ldx #$10                                                          // 201b: a2 10       ..
    lda #$20 // ' '                                                   // 201d: a9 20       .
    // Set $10 bytes at the address in dst to $20
    jsr fill_bytes                                                    // 201f: 20 41 21     A!
    // Copy Y bytes from the address in src to the address in dst
    jsr copy_bytes                                                    // 2022: 20 4a 21     J!
    // Set product (16 bits) to the byte at src * the byte at src+1
    jsr multiply                                                      // 2025: 20 53 21     S!
    // Compare a (16 bits) with b (16 bits): the carry set if a >= b, the zero flag if
    // they're the same
    jsr compare_a_with_b                                              // 2028: 20 61 21     a!
    jsr sub_c216c                                                     // 202b: 20 6c 21     l!
    jsr sub_c2179                                                     // 202e: 20 79 21     y!
    // Set product (16 bits) to num1 * num2 (signed)
    jsr signed_multiply_num1_by_num2                                  // 2031: 20 84 21     .!
    // Negate a (16 bits)
    jsr negate_a                                                      // 2034: 20 a2 21     .!
    // Set b (16 bits) to its absolute value
    jsr abs_b                                                         // 2037: 20 b0 21     .!
    // Set the carry if a (16 bits) >= b (16 bits)
    // Compare a (16 bits) with b (16 bits) (signed): the N flag set if a < b
    jsr signed_compare_a_with_b                                       // 203a: 20 c2 21     .!
    jsr sub_c21cf                                                     // 203d: 20 cf 21     .!
    jsr sub_c21e9                                                     // 2040: 20 e9 21     .!
    jsr sub_c2208                                                     // 2043: 20 08 22     ."
    // Write A in decimal at buffer+count, adding the number of characters to count
    jsr write_a_in_decimal                                            // 2046: 20 1f 22     ."
    // Write A as 2 hex digits (in lower case) at buffer+count, adding the number of
    // characters to count
    jsr write_a_in_hex                                                // 2049: 20 50 22     P"
    // Read a decimal number from the text at text_ptr+Y into number (16 bits), leaving
    // Y at the character after it
    jsr read_decimal_number                                           // 204c: 20 6b 22     k"
    // Set Y to the length of the string at the address in str1 (up to a 0)
    jsr string_length                                                 // 204f: 20 a3 22     ."
    // Copy the string at str1+Y, and the CR at its end, to str2+Y
    jsr copy_string                                                   // 2052: 20 ad 22     ."
    // Compare the strings at str1+Y and str2+Y, up to a CR: the zero flag set if
    // they're the same, the carry set if the first isn't less
    jsr compare_strings                                               // 2055: 20 b7 22     ."
    jsr divide_long_by_dvs                                            // 2058: 20 c5 22     ."
    // Set A to A mod 10
    jsr a_mod_10                                                      // 205b: 20 e5 22     ."
    jsr sub_c22ed                                                     // 205e: 20 ed 22     ."
    // Divide X by 5, giving the quotient in Y and the remainder in A and X
    jsr divide_x_by_5                                                 // 2061: 20 07 23     .#
    // Set the zero flag if a (16 bits) and b (16 bits) are the same
    jsr compare_a_with_b_2                                            // 2064: 20 17 23     .#
    jsr sub_c2322                                                     // 2067: 20 22 23     "#
    jsr sub_c2328                                                     // 206a: 20 28 23     (#
    rts                                                               // 206d: 60          `

multiply_num1_by_num2
    // On Entry:
    //     num1, num2 and product_lo are inputs
    // On Exit:
    //     Y is preserved
    // Set product (16 bits) to num1 * num2
    lda #0                                                            // 206e: a9 00       ..
    sta product_hi                                                    // 2070: 85 73       .s
    ldx #8                                                            // 2072: a2 08       ..
loop_c2074
    lsr num1                                                          // 2074: 46 70       Fp
    bcc c207b                                                         // 2076: 90 03       ..
    clc                                                               // 2078: 18          .
    adc num2                                                          // 2079: 65 71       eq
c207b
    ror                                                               // 207b: 6a          j
    ror product_lo                                                    // 207c: 66 72       fr
    dex                                                               // 207e: ca          .
    bne loop_c2074                                                    // 207f: d0 f3       ..
    sta product_hi                                                    // 2081: 85 73       .s
    rts                                                               // 2083: 60          `

multiply_a_by_b
    // On Entry:
    //     a, b, l0079 and result are inputs
    // Set result (32 bits) to a (16 bits) * b (16 bits)
    lda #0                                                            // 2084: a9 00       ..
    sta l007a                                                         // 2086: 85 7a       .z
    sta l007b                                                         // 2088: 85 7b       .{
    ldx #$10                                                          // 208a: a2 10       ..
loop_c208c
    lsr b_hi                                                          // 208c: 46 77       Fw
    ror b_lo                                                          // 208e: 66 76       fv
    bcc c209f                                                         // 2090: 90 0d       ..
    // Add a to l007a (16 bits)
    lda l007a                                                         // 2092: a5 7a       .z
    clc                                                               // 2094: 18          .
    adc a_lo                                                          // 2095: 65 74       et
    sta l007a                                                         // 2097: 85 7a       .z
    lda l007b                                                         // 2099: a5 7b       .{
    adc a_hi                                                          // 209b: 65 75       eu
    sta l007b                                                         // 209d: 85 7b       .{
c209f
    ror l007b                                                         // 209f: 66 7b       f{
    ror l007a                                                         // 20a1: 66 7a       fz
    ror l0079                                                         // 20a3: 66 79       fy
    ror result                                                        // 20a5: 66 78       fx
    dex                                                               // 20a7: ca          .
    bne loop_c208c                                                    // 20a8: d0 e2       ..
    rts                                                               // 20aa: 60          `

divide_dividend_by_divisor
    // On Entry:
    //     dividend, divisor and l007d are inputs
    // Divide dividend (16 bits) by divisor, giving the quotient in dividend (16 bits)
    // and the remainder in A
    lda #0                                                            // 20ab: a9 00       ..
    ldx #$10                                                          // 20ad: a2 10       ..
loop_c20af
    asl dividend                                                      // 20af: 06 7c       .|
    rol l007d                                                         // 20b1: 26 7d       &}
    rol                                                               // 20b3: 2a          *
    bcs c20ba                                                         // 20b4: b0 04       ..
    cmp divisor                                                       // 20b6: c5 7e       .~
    bcc c20be                                                         // 20b8: 90 04       ..
c20ba
    sbc divisor                                                       // 20ba: e5 7e       .~
    inc dividend                                                      // 20bc: e6 7c       .|
c20be
    dex                                                               // 20be: ca          .
    bne loop_c20af                                                    // 20bf: d0 ee       ..
    rts                                                               // 20c1: 60          `

square_root_n
    // On Entry:
    //     n is an input
    // Set root to the square root of n (16 bits), rounded down
    lda #0                                                            // 20c2: a9 00       ..
    sta root                                                          // 20c4: 85 82       ..
    sta rem                                                           // 20c6: 85 83       ..
    ldx #8                                                            // 20c8: a2 08       ..
loop_c20ca
    sec                                                               // 20ca: 38          8
    lda n_hi                                                          // 20cb: a5 81       ..
    sbc #$40 // '@'                                                   // 20cd: e9 40       .@
    tay                                                               // 20cf: a8          .
    lda rem                                                           // 20d0: a5 83       ..
    sbc root                                                          // 20d2: e5 82       ..
    bcc c20da                                                         // 20d4: 90 04       ..
    sty n_hi                                                          // 20d6: 84 81       ..
    sta rem                                                           // 20d8: 85 83       ..
c20da
    rol root                                                          // 20da: 26 82       &.
    asl n_lo                                                          // 20dc: 06 80       ..
    rol n_hi                                                          // 20de: 26 81       &.
    rol rem                                                           // 20e0: 26 83       &.
    asl n_lo                                                          // 20e2: 06 80       ..
    rol n_hi                                                          // 20e4: 26 81       &.
    rol rem                                                           // 20e6: 26 83       &.
    dex                                                               // 20e8: ca          .
    bne loop_c20ca                                                    // 20e9: d0 df       ..
    rts                                                               // 20eb: 60          `

bin_to_bcd
    // On Entry:
    //     bin is an input
    // Set bcd (16 bits) to bin in binary-coded decimal
    lda #0                                                            // 20ec: a9 00       ..
    sta bcd                                                           // 20ee: 85 85       ..
    sta l0086                                                         // 20f0: 85 86       ..
    ldx #8                                                            // 20f2: a2 08       ..
    sed                                                               // 20f4: f8          .
loop_c20f5
    asl bin                                                           // 20f5: 06 84       ..
    lda bcd                                                           // 20f7: a5 85       ..
    adc bcd                                                           // 20f9: 65 85       e.
    sta bcd                                                           // 20fb: 85 85       ..
    lda l0086                                                         // 20fd: a5 86       ..
    adc l0086                                                         // 20ff: 65 86       e.
    sta l0086                                                         // 2101: 85 86       ..
    dex                                                               // 2103: ca          .
    bne loop_c20f5                                                    // 2104: d0 ef       ..
    cld                                                               // 2106: d8          .
    rts                                                               // 2107: 60          `

a_from_bcd
    // On Entry:
    //     A is an input
    // Convert A from binary-coded decimal
    tax                                                               // 2108: aa          .
    and #$0f                                                          // 2109: 29 0f       ).
    sta temp                                                          // 210b: 85 87       ..
    txa                                                               // 210d: 8a          .
    and #$f0                                                          // 210e: 29 f0       ).
    lsr                                                               // 2110: 4a          J
    sta bcd                                                           // 2111: 85 85       ..
    lsr                                                               // 2113: 4a          J
    lsr                                                               // 2114: 4a          J
    clc                                                               // 2115: 18          .   // Redundant instruction?
    adc bcd                                                           // 2116: 65 85       e.
    adc temp                                                          // 2118: 65 87       e.
    rts                                                               // 211a: 60          `

multiply_num1_by_num2_high
    // On Entry:
    //     num1 and num2 are inputs
    // Set A to num1 * num2 / 256, rounded down
    lda #0                                                            // 211b: a9 00       ..
    ldx #8                                                            // 211d: a2 08       ..
loop_c211f
    lsr num1                                                          // 211f: 46 70       Fp
    bcc c2126                                                         // 2121: 90 03       ..
    clc                                                               // 2123: 18          .
    adc num2                                                          // 2124: 65 71       eq
c2126
    ror                                                               // 2126: 6a          j
    dex                                                               // 2127: ca          .
    bne loop_c211f                                                    // 2128: d0 f5       ..
    rts                                                               // 212a: 60          `

sub_c212b
    // On Entry:
    //     A is an input
    asl                                                               // 212b: 0a          .
    adc #1                                                            // 212c: 69 01       i.
    jsr oswrch                                                        // 212e: 20 ee ff     ..
    rts                                                               // 2131: 60          `

sub_c2132
    // On Entry:
    //     num1 and num2 are inputs
    lda #0                                                            // 2132: a9 00       ..
    ldx #8                                                            // 2134: a2 08       ..
loop_c2136
    lsr num1                                                          // 2136: 46 70       Fp
    bcc c213d                                                         // 2138: 90 03       ..
    clc                                                               // 213a: 18          .
    adc num2                                                          // 213b: 65 71       eq
c213d
    dex                                                               // 213d: ca          .
    bne loop_c2136                                                    // 213e: d0 f6       ..
    rts                                                               // 2140: 60          `

fill_bytes
    // On Entry:
    //     A: $20
    //     X: $10
    //     dst and dst+1 are inputs
    // Set X bytes at the address in dst to A
    ldy #0                                                            // 2141: a0 00       ..
loop_c2143
    sta (dst),y                                                       // 2143: 91 8a       ..  // A=$20
    iny                                                               // 2145: c8          .
    dex                                                               // 2146: ca          .
    bne loop_c2143                                                    // 2147: d0 fa       ..
    rts                                                               // 2149: 60          `

copy_bytes
    // On Entry:
    //     Y is an input
    //     dst, dst+1, src and src+1 are inputs
    // Copy Y bytes from the address in src to the address in dst
    dey                                                               // 214a: 88          .
    lda (src),y                                                       // 214b: b1 88       ..
    sta (dst),y                                                       // 214d: 91 8a       ..
    tya                                                               // 214f: 98          .
    bne copy_bytes                                                    // 2150: d0 f8       ..
    rts                                                               // 2152: 60          `

multiply
    // On Entry:
    //     product_lo, src and src+1 are inputs
    // On Exit:
    //     X: 0
    // Set product (16 bits) to the byte at src * the byte at src+1
    ldy #0                                                            // 2153: a0 00       ..
    lda (src),y                                                       // 2155: b1 88       ..
    sta num1                                                          // 2157: 85 70       .p
    iny                                                               // 2159: c8          .   // Y=1
    lda (src),y                                                       // 215a: b1 88       ..
    sta num2                                                          // 215c: 85 71       .q
    jmp multiply_num1_by_num2                                         // 215e: 4c 6e 20    Ln

compare_a_with_b
    // On Entry:
    //     a and b are inputs
    // On Exit:
    //     X and Y are preserved
    // Compare a (16 bits) with b (16 bits): the carry set if a >= b, the zero flag if
    // they're the same
    lda a_hi                                                          // 2161: a5 75       .u
    cmp b_hi                                                          // 2163: c5 77       .w
    bne return_1                                                      // 2165: d0 04       ..
    lda a_lo                                                          // 2167: a5 74       .t
    cmp b_lo                                                          // 2169: c5 76       .v
return_1
    rts                                                               // 216b: 60          `

sub_c216c
    // On Entry:
    //     X: 0
    //     Y is an input
    //     l0000 and l0001 are inputs
    // On Exit:
    //     Y is preserved
    lda l0001,x                                                       // 216c: b5 01       ..  // Offset X=0
    cmp l0001,y                                                       // 216e: d9 01 00    ...
    bne return_2                                                      // 2171: d0 05       ..
    lda l0000,x                                                       // 2173: b5 00       ..
    cmp l0000,y                                                       // 2175: d9 00 00    ...
return_2
    rts                                                               // 2178: 60          `

sub_c2179
    // On Entry:
    //     num1, num2, rem and temp are inputs
    // On Exit:
    //     Y is preserved
    lda num1                                                          // 2179: a5 70       .p
    cmp num2                                                          // 217b: c5 71       .q
    bne return_3                                                      // 217d: d0 04       ..
    lda temp                                                          // 217f: a5 87       ..
    cmp rem                                                           // 2181: c5 83       ..
return_3
    rts                                                               // 2183: 60          `

signed_multiply_num1_by_num2
    // On Entry:
    //     num1, num2 and product_lo are inputs
    // On Exit:
    //     Y is preserved
    // Set product (16 bits) to num1 * num2 (signed)
    lda num1                                                          // 2184: a5 70       .p
    sta temp                                                          // 2186: 85 87       ..
    // Set product (16 bits) to num1 * num2
    jsr multiply_num1_by_num2                                         // 2188: 20 6e 20     n
    lda temp                                                          // 218b: a5 87       ..
    bpl c2196                                                         // 218d: 10 07       ..
    sec                                                               // 218f: 38          8
    lda product_hi                                                    // 2190: a5 73       .s
    sbc num2                                                          // 2192: e5 71       .q
    sta product_hi                                                    // 2194: 85 73       .s
c2196
    lda num2                                                          // 2196: a5 71       .q
    bpl return_4                                                      // 2198: 10 07       ..
    sec                                                               // 219a: 38          8
    lda product_hi                                                    // 219b: a5 73       .s
    sbc temp                                                          // 219d: e5 87       ..
    sta product_hi                                                    // 219f: 85 73       .s
return_4
    rts                                                               // 21a1: 60          `

negate_a
    // On Entry:
    //     a is an input
    // On Exit:
    //     Y is preserved
    // Negate a (16 bits)
    sec                                                               // 21a2: 38          8
    lda #0                                                            // 21a3: a9 00       ..
    sbc a_lo                                                          // 21a5: e5 74       .t
    sta a_lo                                                          // 21a7: 85 74       .t
    lda #0                                                            // 21a9: a9 00       ..
    sbc a_hi                                                          // 21ab: e5 75       .u
    sta a_hi                                                          // 21ad: 85 75       .u
    rts                                                               // 21af: 60          `

abs_b
    // On Entry:
    //     b is an input
    // On Exit:
    //     Y is preserved
    // Set b (16 bits) to its absolute value
    lda b_hi                                                          // 21b0: a5 77       .w
    bpl return_5                                                      // 21b2: 10 0d       ..
    // Negate b (16 bits)
    sec                                                               // 21b4: 38          8
    lda #0                                                            // 21b5: a9 00       ..
    sbc b_lo                                                          // 21b7: e5 76       .v
    sta b_lo                                                          // 21b9: 85 76       .v
    lda #0                                                            // 21bb: a9 00       ..
    sbc b_hi                                                          // 21bd: e5 77       .w
    sta b_hi                                                          // 21bf: 85 77       .w
return_5
    rts                                                               // 21c1: 60          `

signed_compare_a_with_b
    // On Entry:
    //     a and b are inputs
    // On Exit:
    //     Y is preserved
    // Set the carry if a (16 bits) >= b (16 bits)
    // Compare a (16 bits) with b (16 bits) (signed): the N flag set if a < b
    lda a_lo                                                          // 21c2: a5 74       .t
    cmp b_lo                                                          // 21c4: c5 76       .v
    lda a_hi                                                          // 21c6: a5 75       .u
    sbc b_hi                                                          // 21c8: e5 77       .w
    bvc return_6                                                      // 21ca: 50 02       P.
    eor #$80                                                          // 21cc: 49 80       I.
return_6
    rts                                                               // 21ce: 60          `

sub_c21cf
    // On Entry:
    //     l0079, l007a, l007b and result are inputs
    // On Exit:
    //     Y is preserved
    // Negate result (32 bits, high byte first)
    sec                                                               // 21cf: 38          8
    lda #0                                                            // 21d0: a9 00       ..
    sbc l007b                                                         // 21d2: e5 7b       .{
    sta l007b                                                         // 21d4: 85 7b       .{
    lda #0                                                            // 21d6: a9 00       ..
    sbc l007a                                                         // 21d8: e5 7a       .z
    sta l007a                                                         // 21da: 85 7a       .z
    lda #0                                                            // 21dc: a9 00       ..
    sbc l0079                                                         // 21de: e5 79       .y
    sta l0079                                                         // 21e0: 85 79       .y
    lda #0                                                            // 21e2: a9 00       ..
    sbc result                                                        // 21e4: e5 78       .x
    sta result                                                        // 21e6: 85 78       .x
    rts                                                               // 21e8: 60          `

sub_c21e9
    // On Entry:
    //     b, l0079 and result are inputs
    // On Exit:
    //     Y is preserved
    // Set b (16 bits) to its absolute value
    lda b_hi                                                          // 21e9: a5 77       .w
    bpl c21fa                                                         // 21eb: 10 0d       ..
    // Negate b (16 bits)
    sec                                                               // 21ed: 38          8
    lda #0                                                            // 21ee: a9 00       ..
    sbc b_lo                                                          // 21f0: e5 76       .v
    sta b_lo                                                          // 21f2: 85 76       .v
    lda #0                                                            // 21f4: a9 00       ..
    sbc b_hi                                                          // 21f6: e5 77       .w
    sta b_hi                                                          // 21f8: 85 77       .w
c21fa
    // Add b to result (16 bits)
    clc                                                               // 21fa: 18          .
    lda result                                                        // 21fb: a5 78       .x
    adc b_lo                                                          // 21fd: 65 76       ev
    sta result                                                        // 21ff: 85 78       .x
    lda l0079                                                         // 2201: a5 79       .y
    adc b_hi                                                          // 2203: 65 77       ew
    sta l0079                                                         // 2205: 85 79       .y
    rts                                                               // 2207: 60          `

sub_c2208
    // On Entry:
    //     A and Y are inputs
    //     count is an input
    // Set Y to Y mod A
    sta temp                                                          // 2208: 85 87       ..
    tya                                                               // 220a: 98          .
    ldx #$2f // '/'                                                   // 220b: a2 2f       ./
    sec                                                               // 220d: 38          8
loop_c220e
    inx                                                               // 220e: e8          .
    sbc temp                                                          // 220f: e5 87       ..
    bcs loop_c220e                                                    // 2211: b0 fb       ..
    adc temp                                                          // 2213: 65 87       e.
    tay                                                               // 2215: a8          .
    txa                                                               // 2216: 8a          .
    ldx count                                                         // 2217: a6 8c       ..
    sta buffer,x                                                      // 2219: 9d 00 04    ...
    inc count                                                         // 221c: e6 8c       ..
    rts                                                               // 221e: 60          `

write_a_in_decimal
    // On Entry:
    //     A is an input
    //     count is an input
    // Write A in decimal at buffer+count, adding the number of characters to count
    ldx count                                                         // 221f: a6 8c       ..
    ldy #$64 // 'd'                                                   // 2221: a0 64       .d
    jsr sub_c2234                                                     // 2223: 20 34 22     4"
    ldy #$0a                                                          // 2226: a0 0a       ..
    jsr sub_c2234                                                     // 2228: 20 34 22     4"
    ora #$30 // '0'                                                   // 222b: 09 30       .0
    sta buffer,x                                                      // 222d: 9d 00 04    ...
    inx                                                               // 2230: e8          .
    stx count                                                         // 2231: 86 8c       ..
    rts                                                               // 2233: 60          `

sub_c2234
    // On Entry:
    //     Y: $0a or $64
    //     A and X are inputs
    //     count is an input
    // Set A to A mod Y
    sty temp                                                          // 2234: 84 87       ..
    ldy #$2f // '/'                                                   // 2236: a0 2f       ./
    sec                                                               // 2238: 38          8
loop_c2239
    iny                                                               // 2239: c8          .
    sbc temp                                                          // 223a: e5 87       ..
    bcs loop_c2239                                                    // 223c: b0 fb       ..
    adc temp                                                          // 223e: 65 87       e.
    cpy #$30 // '0'                                                   // 2240: c0 30       .0
    bne c2248                                                         // 2242: d0 04       ..
    cpx count                                                         // 2244: e4 8c       ..
    beq return_7                                                      // 2246: f0 07       ..
c2248
    pha                                                               // 2248: 48          H
    tya                                                               // 2249: 98          .
    sta buffer,x                                                      // 224a: 9d 00 04    ...
    pla                                                               // 224d: 68          h
    inx                                                               // 224e: e8          .
return_7
    rts                                                               // 224f: 60          `

write_a_in_hex
    // On Entry:
    //     A is an input
    //     count is an input
    // On Exit:
    //     Y is preserved
    // Write A as 2 hex digits (in lower case) at buffer+count, adding the number of
    // characters to count
    pha                                                               // 2250: 48          H
    lsr                                                               // 2251: 4a          J
    lsr                                                               // 2252: 4a          J
    lsr                                                               // 2253: 4a          J
    lsr                                                               // 2254: 4a          J
    // Write the low 4 bits of A as a hex digit (in lower case) at buffer+count, adding
    // the number of characters to count
    jsr write_hex_digit                                               // 2255: 20 59 22     Y"
    pla                                                               // 2258: 68          h
write_hex_digit
    // On Entry:
    //     A is an input
    //     count is an input
    // On Exit:
    //     Y is preserved
    // Convert the low 4 bits of A to a hex digit ('0' to '9', 'a' to 'f')
    // Write the low 4 bits of A as a hex digit (in lower case) at buffer+count, adding
    // the number of characters to count
    and #$0f                                                          // 2259: 29 0f       ).
    ora #$30 // '0'                                                   // 225b: 09 30       .0
    cmp #$3a // ':'                                                   // 225d: c9 3a       .:
    bcc c2263                                                         // 225f: 90 02       ..
    adc #$26 // '&'                                                   // 2261: 69 26       i&  // Carry is set, so adding 39
c2263
    ldx count                                                         // 2263: a6 8c       ..
    sta buffer,x                                                      // 2265: 9d 00 04    ...
    inc count                                                         // 2268: e6 8c       ..
    rts                                                               // 226a: 60          `

read_decimal_number
    // On Entry:
    //     Y is an input
    //     text_ptr and text_ptr+1 are inputs
    // Read a decimal number from the text at text_ptr+Y into number (16 bits), leaving
    // Y at the character after it
    lda #0                                                            // 226b: a9 00       ..
    sta number                                                        // 226d: 85 8f       ..
    sta l0090                                                         // 226f: 85 90       ..
c2271
    lda (text_ptr),y                                                  // 2271: b1 8d       ..
    sec                                                               // 2273: 38          8
    sbc #$30 // '0'                                                   // 2274: e9 30       .0
    cmp #$0a                                                          // 2276: c9 0a       ..
    bcs return_8                                                      // 2278: b0 28       .(
    pha                                                               // 227a: 48          H
    asl number                                                        // 227b: 06 8f       ..
    rol l0090                                                         // 227d: 26 90       &.
    // Multiply number by 5 (16 bits)
    lda number                                                        // 227f: a5 8f       ..
    ldx l0090                                                         // 2281: a6 90       ..
    asl number                                                        // 2283: 06 8f       ..
    rol l0090                                                         // 2285: 26 90       &.
    asl number                                                        // 2287: 06 8f       ..
    rol l0090                                                         // 2289: 26 90       &.
    clc                                                               // 228b: 18          .
    adc number                                                        // 228c: 65 8f       e.
    sta number                                                        // 228e: 85 8f       ..
    txa                                                               // 2290: 8a          .
    adc l0090                                                         // 2291: 65 90       e.
    sta l0090                                                         // 2293: 85 90       ..
    pla                                                               // 2295: 68          h
    // Add A to number (16 bits)
    clc                                                               // 2296: 18          .
    adc number                                                        // 2297: 65 8f       e.
    sta number                                                        // 2299: 85 8f       ..
    bcc c229f                                                         // 229b: 90 02       ..
    inc l0090                                                         // 229d: e6 90       ..
c229f
    iny                                                               // 229f: c8          .
    bne c2271                                                         // 22a0: d0 cf       ..
return_8
    rts                                                               // 22a2: 60          `

string_length
    // On Entry:
    //     str1 and str1+1 are inputs
    // Set Y to the length of the string at the address in str1 (up to a 0)
    ldy #0                                                            // 22a3: a0 00       ..
    // Search 256 bytes from (str1) for 0
loop_c22a5
    lda (str1),y                                                      // 22a5: b1 91       ..
    beq return_9                                                      // 22a7: f0 03       ..
    iny                                                               // 22a9: c8          .
    bne loop_c22a5                                                    // 22aa: d0 f9       ..
return_9
    rts                                                               // 22ac: 60          `

copy_string
    // On Entry:
    //     Y is an input
    //     str1, str1+1, str2 and str2+1 are inputs
    // Copy the string at str1+Y, and the CR at its end, to str2+Y
    lda (str1),y                                                      // 22ad: b1 91       ..
    sta (str2),y                                                      // 22af: 91 93       ..
    iny                                                               // 22b1: c8          .
    cmp #$0d                                                          // 22b2: c9 0d       ..
    bne copy_string                                                   // 22b4: d0 f7       ..
    rts                                                               // 22b6: 60          `

compare_strings
    // On Entry:
    //     Y is an input
    //     str1, str1+1, str2 and str2+1 are inputs
    // Compare the strings at str1+Y and str2+Y, up to a CR: the zero flag set if
    // they're the same, the carry set if the first isn't less
    lda (str1),y                                                      // 22b7: b1 91       ..
    cmp (str2),y                                                      // 22b9: d1 93       ..
    bne return_10                                                     // 22bb: d0 07       ..
    iny                                                               // 22bd: c8          .
    cmp #$0d                                                          // 22be: c9 0d       ..
    bne compare_strings                                               // 22c0: d0 f5       ..
    lda #0                                                            // 22c2: a9 00       ..
return_10
    rts                                                               // 22c4: 60          `

divide_long_by_dvs
    // On Entry:
    //     dvs, l0096, l0097, l0098, l009a and long are inputs
    // Divide long (32 bits) by dvs (16 bits), giving the quotient in long (16 bits)
    // and the remainder in l0097 (16 bits), for dvs up to $7fff
    ldy #$10                                                          // 22c5: a0 10       ..
loop_c22c7
    asl long                                                          // 22c7: 06 95       ..
    rol l0096                                                         // 22c9: 26 96       &.
    rol l0097                                                         // 22cb: 26 97       &.
    rol l0098                                                         // 22cd: 26 98       &.
    sec                                                               // 22cf: 38          8
    lda l0097                                                         // 22d0: a5 97       ..
    sbc dvs                                                           // 22d2: e5 99       ..
    tax                                                               // 22d4: aa          .
    lda l0098                                                         // 22d5: a5 98       ..
    sbc l009a                                                         // 22d7: e5 9a       ..
    bcc c22e1                                                         // 22d9: 90 06       ..
    stx l0097                                                         // 22db: 86 97       ..
    sta l0098                                                         // 22dd: 85 98       ..
    inc long                                                          // 22df: e6 95       ..
c22e1
    dey                                                               // 22e1: 88          .
    bne loop_c22c7                                                    // 22e2: d0 e3       ..
    rts                                                               // 22e4: 60          `

a_mod_10
    // On Entry:
    //     A is an input
    // Set A to A mod 10
    sec                                                               // 22e5: 38          8
loop_c22e6
    sbc #$0a                                                          // 22e6: e9 0a       ..
    bcs loop_c22e6                                                    // 22e8: b0 fc       ..
    adc #$0a                                                          // 22ea: 69 0a       i.
    rts                                                               // 22ec: 60          `

sub_c22ed
    // On Entry:
    //     l0090 and number are inputs
    // Divide number (16 bits) by 10, giving the quotient in number (16 bits) and the
    // remainder in A
    ldx #$10                                                          // 22ed: a2 10       ..
    lda #0                                                            // 22ef: a9 00       ..
loop_c22f1
    asl number                                                        // 22f1: 06 8f       ..
    rol l0090                                                         // 22f3: 26 90       &.
    rol                                                               // 22f5: 2a          *
    cmp #$0a                                                          // 22f6: c9 0a       ..
    bcc c22fe                                                         // 22f8: 90 04       ..
    sbc #$0a                                                          // 22fa: e9 0a       ..
    inc number                                                        // 22fc: e6 8f       ..
c22fe
    dex                                                               // 22fe: ca          .
    bne loop_c22f1                                                    // 22ff: d0 f0       ..
    ora #$30 // '0'                                                   // 2301: 09 30       .0
    jsr oswrch                                                        // 2303: 20 ee ff     ..
    rts                                                               // 2306: 60          `

divide_x_by_5
    // On Entry:
    //     X is an input
    // Divide X by 5, giving the quotient in Y and the remainder in A and X
    txa                                                               // 2307: 8a          .
    ldy #0                                                            // 2308: a0 00       ..
loop_c230a
    cmp #5                                                            // 230a: c9 05       ..
    bcc c2315                                                         // 230c: 90 07       ..
    iny                                                               // 230e: c8          .
    sec                                                               // 230f: 38          8   // Redundant instruction?
    sbc #5                                                            // 2310: e9 05       ..
    jmp loop_c230a                                                    // 2312: 4c 0a 23    L.#

c2315
    tax                                                               // 2315: aa          .
    rts                                                               // 2316: 60          `

compare_a_with_b_2
    // On Entry:
    //     a and b are inputs
    // Set the zero flag if a (16 bits) and b (16 bits) are the same
    lda b_lo                                                          // 2317: a5 76       .v
    cmp a_lo                                                          // 2319: c5 74       .t
    bne return_11                                                     // 231b: d0 04       ..
    lda b_hi                                                          // 231d: a5 77       .w
    cmp a_hi                                                          // 231f: c5 75       .u
return_11
    rts                                                               // 2321: 60          `

sub_c2322
    // On Entry:
    //     n is an input
    ldx n_lo                                                          // 2322: a6 80       ..
    txa                                                               // 2324: 8a          .
    cmp n_hi                                                          // 2325: c5 81       ..
    rts                                                               // 2327: 60          `

sub_c2328
    // On Entry:
    //     n is an input
    lda #0                                                            // 2328: a9 00       ..
    ldy n_lo                                                          // 232a: a4 80       ..
loop_c232c
    cpy #0                                                            // 232c: c0 00       ..
    beq c2337                                                         // 232e: f0 07       ..
    dey                                                               // 2330: 88          .
    clc                                                               // 2331: 18          .
    adc #$34 // '4'                                                   // 2332: 69 34       i4
    jmp loop_c232c                                                    // 2334: 4c 2c 23    L,#

c2337
    ldy n_hi                                                          // 2337: a4 81       ..
loop_c2339
    cpy #0                                                            // 2339: c0 00       ..
    bne c233f                                                         // 233b: d0 02       ..
    tay                                                               // 233d: a8          .
    rts                                                               // 233e: 60          `

c233f
    dey                                                               // 233f: 88          .
    clc                                                               // 2340: 18          .
    adc #$0d                                                          // 2341: 69 0d       i.
    jmp loop_c2339                                                    // 2343: 4c 39 23    L9#

pydis_end


// Automatically generated labels:
//     c207b
//     c209f
//     c20ba
//     c20be
//     c20da
//     c2126
//     c213d
//     c2196
//     c21fa
//     c2248
//     c2263
//     c2271
//     c229f
//     c22e1
//     c22fe
//     c2315
//     c2337
//     c233f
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
//     loop_c2074
//     loop_c208c
//     loop_c20af
//     loop_c20ca
//     loop_c20f5
//     loop_c211f
//     loop_c2136
//     loop_c2143
//     loop_c220e
//     loop_c2239
//     loop_c22a5
//     loop_c22c7
//     loop_c22e6
//     loop_c22f1
//     loop_c230a
//     loop_c232c
//     loop_c2339
//     return_1
//     return_10
//     return_11
//     return_2
//     return_3
//     return_4
//     return_5
//     return_6
//     return_7
//     return_8
//     return_9
//     sub_c212b
//     sub_c2132
//     sub_c216c
//     sub_c2179
//     sub_c21cf
//     sub_c21e9
//     sub_c2208
//     sub_c2234
//     sub_c22ed
//     sub_c2322
//     sub_c2328

// Stats:
//
//     Total size (Code + Data) = 838 bytes
//     Code                     = 838 bytes (100%)
//     Data                     = 0 bytes (0%)
//
//     Number of instructions   = 452
//     Number of data bytes     = 0 bytes
//     Number of data words     = 0 bytes
//     Number of string bytes   = 0 bytes
//     Number of strings        = 0

