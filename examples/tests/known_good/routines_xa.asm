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
    jsr multiply_num1_by_num2                                         // 2000: 20 5c 20     \ 
    // Set result (32 bits) to a (16 bits) * b (16 bits)
    jsr multiply_a_by_b                                               // 2003: 20 72 20     r
    // Divide dividend (16 bits) by divisor, giving the quotient in dividend (16 bits)
    // and the remainder in A
    jsr divide_dividend_by_divisor                                    // 2006: 20 99 20     .
    // Set root to the square root of n (16 bits), rounded down
    jsr square_root_n                                                 // 2009: 20 b0 20     .
    // Set bcd (16 bits) to bin in binary-coded decimal
    jsr bin_to_bcd                                                    // 200c: 20 da 20     .
    // Convert A from binary-coded decimal
    jsr a_from_bcd                                                    // 200f: 20 f6 20     .
    // Set A to num1 * num2 / 256, rounded down
    jsr multiply_num1_by_num2_high                                    // 2012: 20 09 21     .!
    jsr sub_c2119                                                     // 2015: 20 19 21     .!
    jsr sub_c2120                                                     // 2018: 20 20 21      !
    ldx #$10                                                          // 201b: a2 10       ..
    lda #$20 // ' '                                                   // 201d: a9 20       .
    // Set $10 bytes at the address in dst to $20
    jsr fill_bytes                                                    // 201f: 20 2f 21     /!
    // Copy Y bytes from the address in src to the address in dst
    jsr copy_bytes                                                    // 2022: 20 38 21     8!
    // Set product (16 bits) to the byte at src * the byte at src+1
    jsr multiply                                                      // 2025: 20 41 21     A!
    jsr sub_c214f                                                     // 2028: 20 4f 21     O!
    jsr sub_c215a                                                     // 202b: 20 5a 21     Z!
    jsr sub_c2167                                                     // 202e: 20 67 21     g!
    // Set product (16 bits) to num1 * num2 (signed)
    jsr signed_multiply_num1_by_num2                                  // 2031: 20 72 21     r!
    // Negate a (16 bits)
    jsr negate_a                                                      // 2034: 20 90 21     .!
    // Set b (16 bits) to its absolute value
    jsr abs_b                                                         // 2037: 20 9e 21     .!
    // Set the carry if a (16 bits) >= b (16 bits)
    // Compare a (16 bits) with b (16 bits) (signed): the N flag set if a < b
    jsr signed_compare_a_with_b                                       // 203a: 20 b0 21     .!
    jsr sub_c21bd                                                     // 203d: 20 bd 21     .!
    jsr sub_c21d7                                                     // 2040: 20 d7 21     .!
    jsr sub_c21f6                                                     // 2043: 20 f6 21     .!
    // Write A in decimal at buffer+count, adding the number of characters to count
    jsr write_a_in_decimal                                            // 2046: 20 0d 22     ."
    // Write A as 2 hex digits (in lower case) at buffer+count, adding the number of
    // characters to count
    jsr write_a_in_hex                                                // 2049: 20 3e 22     >"
    // Read a decimal number from the text at text_ptr+Y into number (16 bits), leaving
    // Y at the character after it
    jsr read_decimal_number                                           // 204c: 20 59 22     Y"
    // Set Y to the length of the string at the address in str1 (up to a 0)
    jsr string_length                                                 // 204f: 20 91 22     ."
    // Copy the string at str1+Y, and the CR at its end, to str2+Y
    jsr copy_string                                                   // 2052: 20 9b 22     ."
    // Compare the strings at str1+Y and str2+Y, up to a CR: the zero flag set if
    // they're the same, the carry set if the first isn't less
    jsr compare_strings                                               // 2055: 20 a5 22     ."
    jsr divide_long_by_dvs                                            // 2058: 20 b3 22     ."
    rts                                                               // 205b: 60          `

multiply_num1_by_num2
    // On Entry:
    //     num1, num2 and product_lo are inputs
    // On Exit:
    //     Y is preserved
    // Set product (16 bits) to num1 * num2
    lda #0                                                            // 205c: a9 00       ..
    sta product_hi                                                    // 205e: 85 73       .s
    ldx #8                                                            // 2060: a2 08       ..
loop_c2062
    lsr num1                                                          // 2062: 46 70       Fp
    bcc c2069                                                         // 2064: 90 03       ..
    clc                                                               // 2066: 18          .
    adc num2                                                          // 2067: 65 71       eq
c2069
    ror                                                               // 2069: 6a          j
    ror product_lo                                                    // 206a: 66 72       fr
    dex                                                               // 206c: ca          .
    bne loop_c2062                                                    // 206d: d0 f3       ..
    sta product_hi                                                    // 206f: 85 73       .s
    rts                                                               // 2071: 60          `

multiply_a_by_b
    // On Entry:
    //     a, b, l0079 and result are inputs
    // Set result (32 bits) to a (16 bits) * b (16 bits)
    lda #0                                                            // 2072: a9 00       ..
    sta l007a                                                         // 2074: 85 7a       .z
    sta l007b                                                         // 2076: 85 7b       .{
    ldx #$10                                                          // 2078: a2 10       ..
loop_c207a
    lsr b_hi                                                          // 207a: 46 77       Fw
    ror b_lo                                                          // 207c: 66 76       fv
    bcc c208d                                                         // 207e: 90 0d       ..
    // Add a to l007a (16 bits)
    lda l007a                                                         // 2080: a5 7a       .z
    clc                                                               // 2082: 18          .
    adc a_lo                                                          // 2083: 65 74       et
    sta l007a                                                         // 2085: 85 7a       .z
    lda l007b                                                         // 2087: a5 7b       .{
    adc a_hi                                                          // 2089: 65 75       eu
    sta l007b                                                         // 208b: 85 7b       .{
c208d
    ror l007b                                                         // 208d: 66 7b       f{
    ror l007a                                                         // 208f: 66 7a       fz
    ror l0079                                                         // 2091: 66 79       fy
    ror result                                                        // 2093: 66 78       fx
    dex                                                               // 2095: ca          .
    bne loop_c207a                                                    // 2096: d0 e2       ..
    rts                                                               // 2098: 60          `

divide_dividend_by_divisor
    // On Entry:
    //     dividend, divisor and l007d are inputs
    // Divide dividend (16 bits) by divisor, giving the quotient in dividend (16 bits)
    // and the remainder in A
    lda #0                                                            // 2099: a9 00       ..
    ldx #$10                                                          // 209b: a2 10       ..
loop_c209d
    asl dividend                                                      // 209d: 06 7c       .|
    rol l007d                                                         // 209f: 26 7d       &}
    rol                                                               // 20a1: 2a          *
    bcs c20a8                                                         // 20a2: b0 04       ..
    cmp divisor                                                       // 20a4: c5 7e       .~
    bcc c20ac                                                         // 20a6: 90 04       ..
c20a8
    sbc divisor                                                       // 20a8: e5 7e       .~
    inc dividend                                                      // 20aa: e6 7c       .|
c20ac
    dex                                                               // 20ac: ca          .
    bne loop_c209d                                                    // 20ad: d0 ee       ..
    rts                                                               // 20af: 60          `

square_root_n
    // On Entry:
    //     n is an input
    // Set root to the square root of n (16 bits), rounded down
    lda #0                                                            // 20b0: a9 00       ..
    sta root                                                          // 20b2: 85 82       ..
    sta rem                                                           // 20b4: 85 83       ..
    ldx #8                                                            // 20b6: a2 08       ..
loop_c20b8
    sec                                                               // 20b8: 38          8
    lda n_hi                                                          // 20b9: a5 81       ..
    sbc #$40 // '@'                                                   // 20bb: e9 40       .@
    tay                                                               // 20bd: a8          .
    lda rem                                                           // 20be: a5 83       ..
    sbc root                                                          // 20c0: e5 82       ..
    bcc c20c8                                                         // 20c2: 90 04       ..
    sty n_hi                                                          // 20c4: 84 81       ..
    sta rem                                                           // 20c6: 85 83       ..
c20c8
    rol root                                                          // 20c8: 26 82       &.
    asl n_lo                                                          // 20ca: 06 80       ..
    rol n_hi                                                          // 20cc: 26 81       &.
    rol rem                                                           // 20ce: 26 83       &.
    asl n_lo                                                          // 20d0: 06 80       ..
    rol n_hi                                                          // 20d2: 26 81       &.
    rol rem                                                           // 20d4: 26 83       &.
    dex                                                               // 20d6: ca          .
    bne loop_c20b8                                                    // 20d7: d0 df       ..
    rts                                                               // 20d9: 60          `

bin_to_bcd
    // On Entry:
    //     bin is an input
    // Set bcd (16 bits) to bin in binary-coded decimal
    lda #0                                                            // 20da: a9 00       ..
    sta bcd                                                           // 20dc: 85 85       ..
    sta l0086                                                         // 20de: 85 86       ..
    ldx #8                                                            // 20e0: a2 08       ..
    sed                                                               // 20e2: f8          .
loop_c20e3
    asl bin                                                           // 20e3: 06 84       ..
    lda bcd                                                           // 20e5: a5 85       ..
    adc bcd                                                           // 20e7: 65 85       e.
    sta bcd                                                           // 20e9: 85 85       ..
    lda l0086                                                         // 20eb: a5 86       ..
    adc l0086                                                         // 20ed: 65 86       e.
    sta l0086                                                         // 20ef: 85 86       ..
    dex                                                               // 20f1: ca          .
    bne loop_c20e3                                                    // 20f2: d0 ef       ..
    cld                                                               // 20f4: d8          .
    rts                                                               // 20f5: 60          `

a_from_bcd
    // On Entry:
    //     A is an input
    // Convert A from binary-coded decimal
    tax                                                               // 20f6: aa          .
    and #$0f                                                          // 20f7: 29 0f       ).
    sta temp                                                          // 20f9: 85 87       ..
    txa                                                               // 20fb: 8a          .
    and #$f0                                                          // 20fc: 29 f0       ).
    lsr                                                               // 20fe: 4a          J
    sta bcd                                                           // 20ff: 85 85       ..
    lsr                                                               // 2101: 4a          J
    lsr                                                               // 2102: 4a          J
    clc                                                               // 2103: 18          .   // Redundant instruction?
    adc bcd                                                           // 2104: 65 85       e.
    adc temp                                                          // 2106: 65 87       e.
    rts                                                               // 2108: 60          `

multiply_num1_by_num2_high
    // On Entry:
    //     num1 and num2 are inputs
    // Set A to num1 * num2 / 256, rounded down
    lda #0                                                            // 2109: a9 00       ..
    ldx #8                                                            // 210b: a2 08       ..
loop_c210d
    lsr num1                                                          // 210d: 46 70       Fp
    bcc c2114                                                         // 210f: 90 03       ..
    clc                                                               // 2111: 18          .
    adc num2                                                          // 2112: 65 71       eq
c2114
    ror                                                               // 2114: 6a          j
    dex                                                               // 2115: ca          .
    bne loop_c210d                                                    // 2116: d0 f5       ..
    rts                                                               // 2118: 60          `

sub_c2119
    // On Entry:
    //     A is an input
    asl                                                               // 2119: 0a          .
    adc #1                                                            // 211a: 69 01       i.
    jsr oswrch                                                        // 211c: 20 ee ff     ..
    rts                                                               // 211f: 60          `

sub_c2120
    // On Entry:
    //     num1 and num2 are inputs
    lda #0                                                            // 2120: a9 00       ..
    ldx #8                                                            // 2122: a2 08       ..
loop_c2124
    lsr num1                                                          // 2124: 46 70       Fp
    bcc c212b                                                         // 2126: 90 03       ..
    clc                                                               // 2128: 18          .
    adc num2                                                          // 2129: 65 71       eq
c212b
    dex                                                               // 212b: ca          .
    bne loop_c2124                                                    // 212c: d0 f6       ..
    rts                                                               // 212e: 60          `

fill_bytes
    // On Entry:
    //     A: $20
    //     X: $10
    //     dst and dst+1 are inputs
    // Set X bytes at the address in dst to A
    // Set 16 bytes of memory to 32
    ldy #0                                                            // 212f: a0 00       ..
loop_c2131
    sta (dst),y                                                       // 2131: 91 8a       ..  // A=$20
    iny                                                               // 2133: c8          .
    dex                                                               // 2134: ca          .
    bne loop_c2131                                                    // 2135: d0 fa       ..
    rts                                                               // 2137: 60          `

copy_bytes
    // On Entry:
    //     Y is an input
    //     dst, dst+1, src and src+1 are inputs
    // Copy Y bytes from the address in src to the address in dst
    dey                                                               // 2138: 88          .
    lda (src),y                                                       // 2139: b1 88       ..
    sta (dst),y                                                       // 213b: 91 8a       ..
    tya                                                               // 213d: 98          .
    bne copy_bytes                                                    // 213e: d0 f8       ..
    rts                                                               // 2140: 60          `

multiply
    // On Entry:
    //     product_lo, src and src+1 are inputs
    // On Exit:
    //     X: 0
    // Set product (16 bits) to the byte at src * the byte at src+1
    ldy #0                                                            // 2141: a0 00       ..
    lda (src),y                                                       // 2143: b1 88       ..
    sta num1                                                          // 2145: 85 70       .p
    iny                                                               // 2147: c8          .   // Y=1
    lda (src),y                                                       // 2148: b1 88       ..
    sta num2                                                          // 214a: 85 71       .q
    jmp multiply_num1_by_num2                                         // 214c: 4c 5c 20    L\ 

sub_c214f
    // On Entry:
    //     a and b are inputs
    // On Exit:
    //     X and Y are preserved
    lda a_hi                                                          // 214f: a5 75       .u
    cmp b_hi                                                          // 2151: c5 77       .w
    bne return_1                                                      // 2153: d0 04       ..
    lda a_lo                                                          // 2155: a5 74       .t
    cmp b_lo                                                          // 2157: c5 76       .v
return_1
    rts                                                               // 2159: 60          `

sub_c215a
    // On Entry:
    //     X: 0
    //     Y is an input
    //     l0000 and l0001 are inputs
    // On Exit:
    //     Y is preserved
    lda l0001,x                                                       // 215a: b5 01       ..  // Offset X=0
    cmp l0001,y                                                       // 215c: d9 01 00    ...
    bne return_2                                                      // 215f: d0 05       ..
    lda l0000,x                                                       // 2161: b5 00       ..
    cmp l0000,y                                                       // 2163: d9 00 00    ...
return_2
    rts                                                               // 2166: 60          `

sub_c2167
    // On Entry:
    //     num1, num2, rem and temp are inputs
    // On Exit:
    //     Y is preserved
    lda num1                                                          // 2167: a5 70       .p
    cmp num2                                                          // 2169: c5 71       .q
    bne return_3                                                      // 216b: d0 04       ..
    lda temp                                                          // 216d: a5 87       ..
    cmp rem                                                           // 216f: c5 83       ..
return_3
    rts                                                               // 2171: 60          `

signed_multiply_num1_by_num2
    // On Entry:
    //     num1, num2 and product_lo are inputs
    // On Exit:
    //     Y is preserved
    // Set product (16 bits) to num1 * num2 (signed)
    lda num1                                                          // 2172: a5 70       .p
    sta temp                                                          // 2174: 85 87       ..
    // Set product (16 bits) to num1 * num2
    jsr multiply_num1_by_num2                                         // 2176: 20 5c 20     \ 
    lda temp                                                          // 2179: a5 87       ..
    bpl c2184                                                         // 217b: 10 07       ..
    sec                                                               // 217d: 38          8
    lda product_hi                                                    // 217e: a5 73       .s
    sbc num2                                                          // 2180: e5 71       .q
    sta product_hi                                                    // 2182: 85 73       .s
c2184
    lda num2                                                          // 2184: a5 71       .q
    bpl return_4                                                      // 2186: 10 07       ..
    sec                                                               // 2188: 38          8
    lda product_hi                                                    // 2189: a5 73       .s
    sbc temp                                                          // 218b: e5 87       ..
    sta product_hi                                                    // 218d: 85 73       .s
return_4
    rts                                                               // 218f: 60          `

negate_a
    // On Entry:
    //     a is an input
    // On Exit:
    //     Y is preserved
    // Negate a (16 bits)
    sec                                                               // 2190: 38          8
    lda #0                                                            // 2191: a9 00       ..
    sbc a_lo                                                          // 2193: e5 74       .t
    sta a_lo                                                          // 2195: 85 74       .t
    lda #0                                                            // 2197: a9 00       ..
    sbc a_hi                                                          // 2199: e5 75       .u
    sta a_hi                                                          // 219b: 85 75       .u
    rts                                                               // 219d: 60          `

abs_b
    // On Entry:
    //     b is an input
    // On Exit:
    //     Y is preserved
    // Set b (16 bits) to its absolute value
    lda b_hi                                                          // 219e: a5 77       .w
    bpl return_5                                                      // 21a0: 10 0d       ..
    // Negate b (16 bits)
    sec                                                               // 21a2: 38          8
    lda #0                                                            // 21a3: a9 00       ..
    sbc b_lo                                                          // 21a5: e5 76       .v
    sta b_lo                                                          // 21a7: 85 76       .v
    lda #0                                                            // 21a9: a9 00       ..
    sbc b_hi                                                          // 21ab: e5 77       .w
    sta b_hi                                                          // 21ad: 85 77       .w
return_5
    rts                                                               // 21af: 60          `

signed_compare_a_with_b
    // On Entry:
    //     a and b are inputs
    // On Exit:
    //     Y is preserved
    // Set the carry if a (16 bits) >= b (16 bits)
    // Compare a (16 bits) with b (16 bits) (signed): the N flag set if a < b
    lda a_lo                                                          // 21b0: a5 74       .t
    cmp b_lo                                                          // 21b2: c5 76       .v
    lda a_hi                                                          // 21b4: a5 75       .u
    sbc b_hi                                                          // 21b6: e5 77       .w
    bvc return_6                                                      // 21b8: 50 02       P.
    eor #$80                                                          // 21ba: 49 80       I.
return_6
    rts                                                               // 21bc: 60          `

sub_c21bd
    // On Entry:
    //     l0079, l007a, l007b and result are inputs
    // On Exit:
    //     Y is preserved
    // Negate result (32 bits, high byte first)
    sec                                                               // 21bd: 38          8
    lda #0                                                            // 21be: a9 00       ..
    sbc l007b                                                         // 21c0: e5 7b       .{
    sta l007b                                                         // 21c2: 85 7b       .{
    lda #0                                                            // 21c4: a9 00       ..
    sbc l007a                                                         // 21c6: e5 7a       .z
    sta l007a                                                         // 21c8: 85 7a       .z
    lda #0                                                            // 21ca: a9 00       ..
    sbc l0079                                                         // 21cc: e5 79       .y
    sta l0079                                                         // 21ce: 85 79       .y
    lda #0                                                            // 21d0: a9 00       ..
    sbc result                                                        // 21d2: e5 78       .x
    sta result                                                        // 21d4: 85 78       .x
    rts                                                               // 21d6: 60          `

sub_c21d7
    // On Entry:
    //     b, l0079 and result are inputs
    // On Exit:
    //     Y is preserved
    // Set b (16 bits) to its absolute value
    lda b_hi                                                          // 21d7: a5 77       .w
    bpl c21e8                                                         // 21d9: 10 0d       ..
    // Negate b (16 bits)
    sec                                                               // 21db: 38          8
    lda #0                                                            // 21dc: a9 00       ..
    sbc b_lo                                                          // 21de: e5 76       .v
    sta b_lo                                                          // 21e0: 85 76       .v
    lda #0                                                            // 21e2: a9 00       ..
    sbc b_hi                                                          // 21e4: e5 77       .w
    sta b_hi                                                          // 21e6: 85 77       .w
c21e8
    // Add b to result (16 bits)
    clc                                                               // 21e8: 18          .
    lda result                                                        // 21e9: a5 78       .x
    adc b_lo                                                          // 21eb: 65 76       ev
    sta result                                                        // 21ed: 85 78       .x
    lda l0079                                                         // 21ef: a5 79       .y
    adc b_hi                                                          // 21f1: 65 77       ew
    sta l0079                                                         // 21f3: 85 79       .y
    rts                                                               // 21f5: 60          `

sub_c21f6
    // On Entry:
    //     A and Y are inputs
    //     count is an input
    // Set Y to Y mod A
    sta temp                                                          // 21f6: 85 87       ..
    tya                                                               // 21f8: 98          .
    ldx #$2f // '/'                                                   // 21f9: a2 2f       ./
    sec                                                               // 21fb: 38          8
loop_c21fc
    inx                                                               // 21fc: e8          .
    sbc temp                                                          // 21fd: e5 87       ..
    bcs loop_c21fc                                                    // 21ff: b0 fb       ..
    adc temp                                                          // 2201: 65 87       e.
    tay                                                               // 2203: a8          .
    txa                                                               // 2204: 8a          .
    ldx count                                                         // 2205: a6 8c       ..
    sta buffer,x                                                      // 2207: 9d 00 04    ...
    inc count                                                         // 220a: e6 8c       ..
    rts                                                               // 220c: 60          `

write_a_in_decimal
    // On Entry:
    //     A is an input
    //     count is an input
    // Write A in decimal at buffer+count, adding the number of characters to count
    ldx count                                                         // 220d: a6 8c       ..
    ldy #$64 // 'd'                                                   // 220f: a0 64       .d
    jsr sub_c2222                                                     // 2211: 20 22 22     ""
    ldy #$0a                                                          // 2214: a0 0a       ..
    jsr sub_c2222                                                     // 2216: 20 22 22     ""
    ora #$30 // '0'                                                   // 2219: 09 30       .0
    sta buffer,x                                                      // 221b: 9d 00 04    ...
    inx                                                               // 221e: e8          .
    stx count                                                         // 221f: 86 8c       ..
    rts                                                               // 2221: 60          `

sub_c2222
    // On Entry:
    //     Y: $0a or $64
    //     A and X are inputs
    //     count is an input
    // Set A to A mod Y
    sty temp                                                          // 2222: 84 87       ..
    ldy #$2f // '/'                                                   // 2224: a0 2f       ./
    sec                                                               // 2226: 38          8
loop_c2227
    iny                                                               // 2227: c8          .
    sbc temp                                                          // 2228: e5 87       ..
    bcs loop_c2227                                                    // 222a: b0 fb       ..
    adc temp                                                          // 222c: 65 87       e.
    cpy #$30 // '0'                                                   // 222e: c0 30       .0
    bne c2236                                                         // 2230: d0 04       ..
    cpx count                                                         // 2232: e4 8c       ..
    beq return_7                                                      // 2234: f0 07       ..
c2236
    pha                                                               // 2236: 48          H
    tya                                                               // 2237: 98          .
    sta buffer,x                                                      // 2238: 9d 00 04    ...
    pla                                                               // 223b: 68          h
    inx                                                               // 223c: e8          .
return_7
    rts                                                               // 223d: 60          `

write_a_in_hex
    // On Entry:
    //     A is an input
    //     count is an input
    // On Exit:
    //     Y is preserved
    // Write A as 2 hex digits (in lower case) at buffer+count, adding the number of
    // characters to count
    pha                                                               // 223e: 48          H
    lsr                                                               // 223f: 4a          J
    lsr                                                               // 2240: 4a          J
    lsr                                                               // 2241: 4a          J
    lsr                                                               // 2242: 4a          J
    // Write the low 4 bits of A as a hex digit (in lower case) at buffer+count, adding
    // the number of characters to count
    jsr write_hex_digit                                               // 2243: 20 47 22     G"
    pla                                                               // 2246: 68          h
write_hex_digit
    // On Entry:
    //     A is an input
    //     count is an input
    // On Exit:
    //     Y is preserved
    // Convert the low 4 bits of A to a hex digit ('0' to '9', 'a' to 'f')
    // Write the low 4 bits of A as a hex digit (in lower case) at buffer+count, adding
    // the number of characters to count
    and #$0f                                                          // 2247: 29 0f       ).
    ora #$30 // '0'                                                   // 2249: 09 30       .0
    cmp #$3a // ':'                                                   // 224b: c9 3a       .:
    bcc c2251                                                         // 224d: 90 02       ..
    adc #$26 // '&'                                                   // 224f: 69 26       i&  // Carry is set, so adding 39
c2251
    ldx count                                                         // 2251: a6 8c       ..
    sta buffer,x                                                      // 2253: 9d 00 04    ...
    inc count                                                         // 2256: e6 8c       ..
    rts                                                               // 2258: 60          `

read_decimal_number
    // On Entry:
    //     Y is an input
    //     text_ptr and text_ptr+1 are inputs
    // Read a decimal number from the text at text_ptr+Y into number (16 bits), leaving
    // Y at the character after it
    lda #0                                                            // 2259: a9 00       ..
    sta number                                                        // 225b: 85 8f       ..
    sta l0090                                                         // 225d: 85 90       ..
c225f
    lda (text_ptr),y                                                  // 225f: b1 8d       ..
    sec                                                               // 2261: 38          8
    sbc #$30 // '0'                                                   // 2262: e9 30       .0
    cmp #$0a                                                          // 2264: c9 0a       ..
    bcs return_8                                                      // 2266: b0 28       .(
    pha                                                               // 2268: 48          H
    asl number                                                        // 2269: 06 8f       ..
    rol l0090                                                         // 226b: 26 90       &.
    // Multiply number by 5 (16 bits)
    lda number                                                        // 226d: a5 8f       ..
    ldx l0090                                                         // 226f: a6 90       ..
    asl number                                                        // 2271: 06 8f       ..
    rol l0090                                                         // 2273: 26 90       &.
    asl number                                                        // 2275: 06 8f       ..
    rol l0090                                                         // 2277: 26 90       &.
    clc                                                               // 2279: 18          .
    adc number                                                        // 227a: 65 8f       e.
    sta number                                                        // 227c: 85 8f       ..
    txa                                                               // 227e: 8a          .
    adc l0090                                                         // 227f: 65 90       e.
    sta l0090                                                         // 2281: 85 90       ..
    pla                                                               // 2283: 68          h
    // Add A to number (16 bits)
    clc                                                               // 2284: 18          .
    adc number                                                        // 2285: 65 8f       e.
    sta number                                                        // 2287: 85 8f       ..
    bcc c228d                                                         // 2289: 90 02       ..
    inc l0090                                                         // 228b: e6 90       ..
c228d
    iny                                                               // 228d: c8          .
    bne c225f                                                         // 228e: d0 cf       ..
return_8
    rts                                                               // 2290: 60          `

string_length
    // On Entry:
    //     str1 and str1+1 are inputs
    // Set Y to the length of the string at the address in str1 (up to a 0)
    ldy #0                                                            // 2291: a0 00       ..
    // Search 256 bytes from (str1) for 0
loop_c2293
    lda (str1),y                                                      // 2293: b1 91       ..
    beq return_9                                                      // 2295: f0 03       ..
    iny                                                               // 2297: c8          .
    bne loop_c2293                                                    // 2298: d0 f9       ..
return_9
    rts                                                               // 229a: 60          `

copy_string
    // On Entry:
    //     Y is an input
    //     str1, str1+1, str2 and str2+1 are inputs
    // Copy the string at str1+Y, and the CR at its end, to str2+Y
    lda (str1),y                                                      // 229b: b1 91       ..
    sta (str2),y                                                      // 229d: 91 93       ..
    iny                                                               // 229f: c8          .
    cmp #$0d                                                          // 22a0: c9 0d       ..
    bne copy_string                                                   // 22a2: d0 f7       ..
    rts                                                               // 22a4: 60          `

compare_strings
    // On Entry:
    //     Y is an input
    //     str1, str1+1, str2 and str2+1 are inputs
    // Compare the strings at str1+Y and str2+Y, up to a CR: the zero flag set if
    // they're the same, the carry set if the first isn't less
    lda (str1),y                                                      // 22a5: b1 91       ..
    cmp (str2),y                                                      // 22a7: d1 93       ..
    bne return_10                                                     // 22a9: d0 07       ..
    iny                                                               // 22ab: c8          .
    cmp #$0d                                                          // 22ac: c9 0d       ..
    bne compare_strings                                               // 22ae: d0 f5       ..
    lda #0                                                            // 22b0: a9 00       ..
return_10
    rts                                                               // 22b2: 60          `

divide_long_by_dvs
    // On Entry:
    //     dvs, l0096, l0097, l0098, l009a and long are inputs
    // Divide long (32 bits) by dvs (16 bits), giving the quotient in long (16 bits)
    // and the remainder in l0097 (16 bits), for dvs up to $7fff
    ldy #$10                                                          // 22b3: a0 10       ..
loop_c22b5
    asl long                                                          // 22b5: 06 95       ..
    rol l0096                                                         // 22b7: 26 96       &.
    rol l0097                                                         // 22b9: 26 97       &.
    rol l0098                                                         // 22bb: 26 98       &.
    sec                                                               // 22bd: 38          8
    lda l0097                                                         // 22be: a5 97       ..
    sbc dvs                                                           // 22c0: e5 99       ..
    tax                                                               // 22c2: aa          .
    lda l0098                                                         // 22c3: a5 98       ..
    sbc l009a                                                         // 22c5: e5 9a       ..
    bcc c22cf                                                         // 22c7: 90 06       ..
    stx l0097                                                         // 22c9: 86 97       ..
    sta l0098                                                         // 22cb: 85 98       ..
    inc long                                                          // 22cd: e6 95       ..
c22cf
    dey                                                               // 22cf: 88          .
    bne loop_c22b5                                                    // 22d0: d0 e3       ..
    rts                                                               // 22d2: 60          `

pydis_end


// Automatically generated labels:
//     c2069
//     c208d
//     c20a8
//     c20ac
//     c20c8
//     c2114
//     c212b
//     c2184
//     c21e8
//     c2236
//     c2251
//     c225f
//     c228d
//     c22cf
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
//     loop_c2062
//     loop_c207a
//     loop_c209d
//     loop_c20b8
//     loop_c20e3
//     loop_c210d
//     loop_c2124
//     loop_c2131
//     loop_c21fc
//     loop_c2227
//     loop_c2293
//     loop_c22b5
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
//     sub_c2119
//     sub_c2120
//     sub_c214f
//     sub_c215a
//     sub_c2167
//     sub_c21bd
//     sub_c21d7
//     sub_c21f6
//     sub_c2222

// Stats:
//
//     Total size (Code + Data) = 723 bytes
//     Code                     = 723 bytes (100%)
//     Data                     = 0 bytes (0%)
//
//     Number of instructions   = 390
//     Number of data bytes     = 0 bytes
//     Number of data words     = 0 bytes
//     Number of string bytes   = 0 bytes
//     Number of strings        = 0

