// Memory locations

// Zero page ($0000-$00ff)
ptr             = $0070
l0071           = $0071
dest_lo         = $0072
dest_hi         = $0073
count           = $0074
total_fraction  = $0075
total_pixels    = $0076
total_screens   = $0077
big_top         = $0078
big_middle      = $0079
big_bottom      = $007a
big2_top        = $007b
big2_middle     = $007c
big2_bottom     = $007d
score_hi        = $007e
score_lo        = $007f
speed_low       = $0080
speed_high      = $0088
speed           = $008f

// Other
table       = $2400
values_low  = $2500
values_high = $2510

    * = $2000

pydis_start
start
    jsr sub_c205b                                                     // 2000: 20 5b 20     [
    jsr sub_c2062                                                     // 2003: 20 62 20     b
    jsr sub_c206d                                                     // 2006: 20 6d 20     m
    jsr sub_c2074                                                     // 2009: 20 74 20     t
    jsr sub_c207f                                                     // 200c: 20 7f 20     .
    jsr sub_c2088                                                     // 200f: 20 88 20     .
    jsr sub_c2091                                                     // 2012: 20 91 20     .
    jsr sub_c209d                                                     // 2015: 20 9d 20     .
    jsr sub_c20ab                                                     // 2018: 20 ab 20     .
    jsr sub_c20b9                                                     // 201b: 20 b9 20     .
    jsr sub_c20c7                                                     // 201e: 20 c7 20     .
    jsr sub_c20d3                                                     // 2021: 20 d3 20     .
    jsr sub_c20de                                                     // 2024: 20 de 20     .
    jsr sub_c20ea                                                     // 2027: 20 ea 20     .
    jsr sub_c20f6                                                     // 202a: 20 f6 20     .
    jsr sub_c2107                                                     // 202d: 20 07 21     .!
    jsr sub_c2112                                                     // 2030: 20 12 21     .!
    jsr sub_c211e                                                     // 2033: 20 1e 21     .!
    jsr sub_c212c                                                     // 2036: 20 2c 21     ,!
    jsr sub_c213a                                                     // 2039: 20 3a 21     :!
    jsr sub_c2148                                                     // 203c: 20 48 21     H!
    jsr sub_c2156                                                     // 203f: 20 56 21     V!
    // Negate ptr (16 bits)
    jsr negate_ptr                                                    // 2042: 20 64 21     d!
    jsr sub_c2172                                                     // 2045: 20 72 21     r!
    jsr sub_c2186                                                     // 2048: 20 86 21     .!
    jsr sub_c218d                                                     // 204b: 20 8d 21     .!
    jsr sub_c219d                                                     // 204e: 20 9d 21     .!
    jsr sub_c21ae                                                     // 2051: 20 ae 21     .!
    jsr sub_c21b8                                                     // 2054: 20 b8 21     .!
    jsr sub_c21c9                                                     // 2057: 20 c9 21     .!
    rts                                                               // 205a: 60          `

sub_c205b
    // On Entry:
    //     l0071 and ptr are inputs
    // On Exit:
    //     Y is preserved
    // Increment ptr (16 bits)
    inc ptr                                                           // 205b: e6 70       .p
    bne return_1                                                      // 205d: d0 02       ..
    inc l0071                                                         // 205f: e6 71       .q
return_1
    rts                                                               // 2061: 60          `

sub_c2062
    // On Entry:
    //     total_fraction, total_pixels and total_screens are inputs
    // On Exit:
    //     Y is preserved
    // Increment total (24 bits)
    inc total_fraction                                                // 2062: e6 75       .u
    bne return_2                                                      // 2064: d0 06       ..
    inc total_pixels                                                  // 2066: e6 76       .v
    bne return_2                                                      // 2068: d0 02       ..
    inc total_screens                                                 // 206a: e6 77       .w
return_2
    rts                                                               // 206c: 60          `

sub_c206d
    // On Entry:
    //     speed_high and speed_low are inputs
    // On Exit:
    //     Y is preserved
    // Increment speed_high:speed_low (16 bits)
    inc speed_low                                                     // 206d: e6 80       ..
    bne return_3                                                      // 206f: d0 02       ..
    inc speed_high                                                    // 2071: e6 88       ..
return_3
    rts                                                               // 2073: 60          `

sub_c2074
    // On Exit:
    //     Y is preserved
    ldx #2                                                            // 2074: a2 02       ..
    // Increment values,X (16 bits)
    inc values_low,x                                                  // 2076: fe 00 25    ..%
    bne return_4                                                      // 2079: d0 03       ..
    inc values_high,x                                                 // 207b: fe 10 25    ..%
return_4
    rts                                                               // 207e: 60          `

sub_c207f
    // On Entry:
    //     l0071 and ptr are inputs
    // On Exit:
    //     Y is preserved
    // Decrement ptr (16 bits)
    lda ptr                                                           // 207f: a5 70       .p
    bne c2085                                                         // 2081: d0 02       ..
    dec l0071                                                         // 2083: c6 71       .q
c2085
    dec ptr                                                           // 2085: c6 70       .p
    rts                                                               // 2087: 60          `

sub_c2088
    // On Entry:
    //     dest is an input
    // On Exit:
    //     Y is preserved
    // Decrement dest (16 bits)
    ldx dest_lo                                                       // 2088: a6 72       .r
    bne c208e                                                         // 208a: d0 02       ..
    dec dest_hi                                                       // 208c: c6 73       .s
c208e
    dec dest_lo                                                       // 208e: c6 72       .r
    rts                                                               // 2090: 60          `

sub_c2091
    // On Entry:
    //     l0071 and ptr are inputs
    // On Exit:
    //     Y is preserved
    // Add $28 to ptr (16 bits)
    clc                                                               // 2091: 18          .
    lda ptr                                                           // 2092: a5 70       .p
    adc #$28 // '('                                                   // 2094: 69 28       i(
    sta ptr                                                           // 2096: 85 70       .p
    bcc return_5                                                      // 2098: 90 02       ..
    inc l0071                                                         // 209a: e6 71       .q
return_5
    rts                                                               // 209c: 60          `

sub_c209d
    // On Entry:
    //     l0071 and ptr are inputs
    // On Exit:
    //     Y is preserved
    // Add $0140 to ptr (16 bits)
    clc                                                               // 209d: 18          .
    lda ptr                                                           // 209e: a5 70       .p
    adc #$40 // '@'                                                   // 20a0: 69 40       i@
    sta ptr                                                           // 20a2: 85 70       .p
    lda l0071                                                         // 20a4: a5 71       .q
    adc #1                                                            // 20a6: 69 01       i.
    sta l0071                                                         // 20a8: 85 71       .q
    rts                                                               // 20aa: 60          `

sub_c20ab
    // On Entry:
    //     count is an input
    // On Exit:
    //     Y is preserved
    // Set ptr to table + the byte at count (16 bits)
    clc                                                               // 20ab: 18          .
    lda #<table                                                       // 20ac: a9 00       ..
    adc count                                                         // 20ae: 65 74       et
    sta ptr                                                           // 20b0: 85 70       .p
    lda #>table                                                       // 20b2: a9 24       .$
    adc #0                                                            // 20b4: 69 00       i.
    sta l0071                                                         // 20b6: 85 71       .q
    rts                                                               // 20b8: 60          `

sub_c20b9
    // On Entry:
    //     dest, l0071 and ptr are inputs
    // On Exit:
    //     Y is preserved
    // Add dest to ptr (16 bits)
    clc                                                               // 20b9: 18          .
    lda ptr                                                           // 20ba: a5 70       .p
    adc dest_lo                                                       // 20bc: 65 72       er
    sta ptr                                                           // 20be: 85 70       .p
    lda l0071                                                         // 20c0: a5 71       .q
    adc dest_hi                                                       // 20c2: 65 73       es
    sta l0071                                                         // 20c4: 85 71       .q
    rts                                                               // 20c6: 60          `

sub_c20c7
    // On Entry:
    //     count, l0071 and ptr are inputs
    // On Exit:
    //     Y is preserved
    // Add the byte at count to ptr (16 bits)
    lda ptr                                                           // 20c7: a5 70       .p
    clc                                                               // 20c9: 18          .
    adc count                                                         // 20ca: 65 74       et
    sta ptr                                                           // 20cc: 85 70       .p
    bcc return_6                                                      // 20ce: 90 02       ..
    inc l0071                                                         // 20d0: e6 71       .q
return_6
    rts                                                               // 20d2: 60          `

sub_c20d3
    // On Entry:
    //     Y is an input
    //     l0071 and ptr are inputs
    // Add Y to ptr (16 bits)
    tya                                                               // 20d3: 98          .
    clc                                                               // 20d4: 18          .
    adc ptr                                                           // 20d5: 65 70       ep
    sta ptr                                                           // 20d7: 85 70       .p
    bcc return_7                                                      // 20d9: 90 02       ..
    inc l0071                                                         // 20db: e6 71       .q
return_7
    rts                                                               // 20dd: 60          `

sub_c20de
    // On Entry:
    //     A is an input
    //     l0071 and ptr are inputs
    // Add A to ptr (16 bits)
    clc                                                               // 20de: 18          .
    adc ptr                                                           // 20df: 65 70       ep
    sta ptr                                                           // 20e1: 85 70       .p
    lda #0                                                            // 20e3: a9 00       ..
    adc l0071                                                         // 20e5: 65 71       eq
    sta l0071                                                         // 20e7: 85 71       .q
    rts                                                               // 20e9: 60          `

sub_c20ea
    // On Entry:
    //     l0071 and ptr are inputs
    // Add 4 to ptr (16 bits)
    sec                                                               // 20ea: 38          8
    lda ptr                                                           // 20eb: a5 70       .p
    adc #3                                                            // 20ed: 69 03       i.  // Carry is set, so adding 4
    sta ptr                                                           // 20ef: 85 70       .p
    bcc return_8                                                      // 20f1: 90 02       ..
    inc l0071                                                         // 20f3: e6 71       .q
return_8
    rts                                                               // 20f5: 60          `

sub_c20f6
    // On Entry:
    //     count, l0071 and ptr are inputs
    lda count                                                         // 20f6: a5 74       .t
    cmp #5                                                            // 20f8: c9 05       ..
    bcs return_9                                                      // 20fa: b0 0a       ..
    // Add 5 to ptr (16 bits)
    lda ptr                                                           // 20fc: a5 70       .p
    adc #5                                                            // 20fe: 69 05       i.
    sta ptr                                                           // 2100: 85 70       .p
    bcc return_9                                                      // 2102: 90 02       ..
    inc l0071                                                         // 2104: e6 71       .q
return_9
    rts                                                               // 2106: 60          `

sub_c2107
    // On Entry:
    //     C is an input
    //     l0071 and ptr are inputs
    lda ptr                                                           // 2107: a5 70       .p
    adc #1                                                            // 2109: 69 01       i.
    sta ptr                                                           // 210b: 85 70       .p
    bcc return_10                                                     // 210d: 90 02       ..
    inc l0071                                                         // 210f: e6 71       .q
return_10
    rts                                                               // 2111: 60          `

sub_c2112
    // On Entry:
    //     l0071 and ptr are inputs
    // Subtract 8 from ptr (16 bits)
    sec                                                               // 2112: 38          8
    lda ptr                                                           // 2113: a5 70       .p
    sbc #8                                                            // 2115: e9 08       ..
    sta ptr                                                           // 2117: 85 70       .p
    bcs return_11                                                     // 2119: b0 02       ..
    dec l0071                                                         // 211b: c6 71       .q
return_11
    rts                                                               // 211d: 60          `

sub_c211e
    // On Entry:
    //     dest, l0071 and ptr are inputs
    // Subtract dest from ptr (16 bits)
    sec                                                               // 211e: 38          8
    lda ptr                                                           // 211f: a5 70       .p
    sbc dest_lo                                                       // 2121: e5 72       .r
    sta ptr                                                           // 2123: 85 70       .p
    lda l0071                                                         // 2125: a5 71       .q
    sbc dest_hi                                                       // 2127: e5 73       .s
    sta l0071                                                         // 2129: 85 71       .q
    rts                                                               // 212b: 60          `

sub_c212c
    // On Entry:
    //     dest, l0071 and ptr are inputs
    // Set total to ptr - dest (16 bits)
    sec                                                               // 212c: 38          8
    lda ptr                                                           // 212d: a5 70       .p
    sbc dest_lo                                                       // 212f: e5 72       .r
    sta total_fraction                                                // 2131: 85 75       .u
    lda l0071                                                         // 2133: a5 71       .q
    sbc dest_hi                                                       // 2135: e5 73       .s
    sta total_pixels                                                  // 2137: 85 76       .v
    rts                                                               // 2139: 60          `

sub_c213a
    // On Entry:
    //     dest, l0071 and ptr are inputs
    // Set total to dest + ptr (16 bits)
    clc                                                               // 213a: 18          .
    lda dest_lo                                                       // 213b: a5 72       .r
    adc ptr                                                           // 213d: 65 70       ep
    sta total_fraction                                                // 213f: 85 75       .u
    lda dest_hi                                                       // 2141: a5 73       .s
    adc l0071                                                         // 2143: 65 71       eq
    sta total_pixels                                                  // 2145: 85 76       .v
    rts                                                               // 2147: 60          `

sub_c2148
    // On Entry:
    //     l0071 and ptr are inputs
    // Subtract 8 from ptr (16 bits)
    clc                                                               // 2148: 18          .
    lda ptr                                                           // 2149: a5 70       .p
    adc #$f8                                                          // 214b: 69 f8       i.
    sta ptr                                                           // 214d: 85 70       .p
    lda l0071                                                         // 214f: a5 71       .q
    adc #$ff                                                          // 2151: 69 ff       i.
    sta l0071                                                         // 2153: 85 71       .q
    rts                                                               // 2155: 60          `

sub_c2156
    // On Entry:
    //     l0071 and ptr are inputs
    // Increment ptr (16 bits)
    clc                                                               // 2156: 18          .
    lda ptr                                                           // 2157: a5 70       .p
    adc #1                                                            // 2159: 69 01       i.
    sta ptr                                                           // 215b: 85 70       .p
    lda l0071                                                         // 215d: a5 71       .q
    adc #0                                                            // 215f: 69 00       i.
    sta l0071                                                         // 2161: 85 71       .q
    rts                                                               // 2163: 60          `

negate_ptr
    // On Entry:
    //     l0071 and ptr are inputs
    // Negate ptr (16 bits)
    sec                                                               // 2164: 38          8
    lda #0                                                            // 2165: a9 00       ..
    sbc ptr                                                           // 2167: e5 70       .p
    sta ptr                                                           // 2169: 85 70       .p
    lda #0                                                            // 216b: a9 00       ..
    sbc l0071                                                         // 216d: e5 71       .q
    sta l0071                                                         // 216f: 85 71       .q
    rts                                                               // 2171: 60          `

sub_c2172
    // On Entry:
    //     big2_bottom, big2_middle, big2_top, big_bottom, big_middle and big_top are
    //     inputs
    // Add big2 to big (24 bits, high byte first)
    clc                                                               // 2172: 18          .
    lda big_bottom                                                    // 2173: a5 7a       .z
    adc big2_bottom                                                   // 2175: 65 7d       e}
    sta big_bottom                                                    // 2177: 85 7a       .z
    lda big_middle                                                    // 2179: a5 79       .y
    adc big2_middle                                                   // 217b: 65 7c       e|
    sta big_middle                                                    // 217d: 85 79       .y
    lda big_top                                                       // 217f: a5 78       .x
    adc big2_top                                                      // 2181: 65 7b       e{
    sta big_top                                                       // 2183: 85 78       .x
    rts                                                               // 2185: 60          `

sub_c2186
    // On Entry:
    //     score_hi and score_lo are inputs
    // Increment score (16 bits)
    inc score_lo                                                      // 2186: e6 7f       ..
    bne return_12                                                     // 2188: d0 02       ..
    inc score_hi                                                      // 218a: e6 7e       .~
return_12
    rts                                                               // 218c: 60          `

sub_c218d
    // On Entry:
    //     l0071 and ptr are inputs
    // Increment ptr (4 digits, BCD)
    sed                                                               // 218d: f8          .
    clc                                                               // 218e: 18          .
    lda ptr                                                           // 218f: a5 70       .p
    adc #1                                                            // 2191: 69 01       i.
    sta ptr                                                           // 2193: 85 70       .p
    lda l0071                                                         // 2195: a5 71       .q
    adc #0                                                            // 2197: 69 00       i.
    sta l0071                                                         // 2199: 85 71       .q
    cld                                                               // 219b: d8          .
    rts                                                               // 219c: 60          `

sub_c219d
    // On Entry:
    //     ptr and ptr+1 are inputs
    ldy #0                                                            // 219d: a0 00       ..
    clc                                                               // 219f: 18          .
    lda (ptr),y                                                       // 21a0: b1 70       .p
    adc #1                                                            // 21a2: 69 01       i.
    sta (ptr),y                                                       // 21a4: 91 70       .p
    iny                                                               // 21a6: c8          .   // Y=1
    lda (ptr),y                                                       // 21a7: b1 70       .p
    adc #0                                                            // 21a9: 69 00       i.
    sta (ptr),y                                                       // 21ab: 91 70       .p
    rts                                                               // 21ad: 60          `

sub_c21ae
    // On Entry:
    //     A is an input
    //     ptr is an input
    clc                                                               // 21ae: 18          .
    adc ptr                                                           // 21af: 65 70       ep
    sta ptr                                                           // 21b1: 85 70       .p
    bcc return_13                                                     // 21b3: 90 02       ..
    inc ptr                                                           // 21b5: e6 70       .p
return_13
    rts                                                               // 21b7: 60          `

sub_c21b8
    // On Entry:
    //     count and l0071 are inputs
    lda count                                                         // 21b8: a5 74       .t
    asl                                                               // 21ba: 0a          .
    rol l0071                                                         // 21bb: 26 71       &q
    // Set ptr to l0071:A + table (16 bits)
    clc                                                               // 21bd: 18          .
    adc #<table                                                       // 21be: 69 00       i.
    sta ptr                                                           // 21c0: 85 70       .p
    lda l0071                                                         // 21c2: a5 71       .q
    adc #>table                                                       // 21c4: 69 24       i$
    sta l0071                                                         // 21c6: 85 71       .q
    rts                                                               // 21c8: 60          `

sub_c21c9
    // On Entry:
    //     count is an input
    ldx #4                                                            // 21c9: a2 04       ..
    // Add the byte at count to values,X (16 bits)
    clc                                                               // 21cb: 18          .
    lda values_low,x                                                  // 21cc: bd 00 25    ..%
    adc count                                                         // 21cf: 65 74       et
    sta values_low,x                                                  // 21d1: 9d 00 25    ..%
    lda values_high,x                                                 // 21d4: bd 10 25    ..% // Offset X=4
    adc #0                                                            // 21d7: 69 00       i.
    sta values_high,x                                                 // 21d9: 9d 10 25    ..%
    rts                                                               // 21dc: 60          `

pydis_end

#if ((table) & $ff) <> $00
#error Assertion failed: <table == $00
#endif
#if (((table) >> 8) & $ff) <> $24
#error Assertion failed: >table == $24
#endif

// Automatically generated labels:
//     c2085
//     c208e
//     l0071
//     return_1
//     return_10
//     return_11
//     return_12
//     return_13
//     return_2
//     return_3
//     return_4
//     return_5
//     return_6
//     return_7
//     return_8
//     return_9
//     sub_c205b
//     sub_c2062
//     sub_c206d
//     sub_c2074
//     sub_c207f
//     sub_c2088
//     sub_c2091
//     sub_c209d
//     sub_c20ab
//     sub_c20b9
//     sub_c20c7
//     sub_c20d3
//     sub_c20de
//     sub_c20ea
//     sub_c20f6
//     sub_c2107
//     sub_c2112
//     sub_c211e
//     sub_c212c
//     sub_c213a
//     sub_c2148
//     sub_c2156
//     sub_c2172
//     sub_c2186
//     sub_c218d
//     sub_c219d
//     sub_c21ae
//     sub_c21b8
//     sub_c21c9

// Stats:
//
//     Total size (Code + Data) = 477 bytes
//     Code                     = 477 bytes (100%)
//     Data                     = 0 bytes (0%)
//
//     Number of instructions   = 249
//     Number of data bytes     = 0 bytes
//     Number of data words     = 0 bytes
//     Number of string bytes   = 0 bytes
//     Number of strings        = 0

