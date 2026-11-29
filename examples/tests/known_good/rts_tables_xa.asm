// Memory locations

// Zero page ($0000-$00ff)
l0070   = $0070

// Other
l0400   = $0400
l0401   = $0401
l0402   = $0402

    * = $2000

pydis_start
start
    lda l0070                                                         // 2000: a5 70       .p
    bmi return_1                                                      // 2002: 30 13       0.
    cmp #3                                                            // 2004: c9 03       ..
    bcs return_2                                                      // 2006: b0 04       ..
    tax                                                               // 2008: aa          .
    jsr sub_c200d                                                     // 2009: 20 0d 20     .
return_2
    rts                                                               // 200c: 60          `

sub_c200d
    // On Entry:
    //     X: 0, 1 or 2
    lda l201b,x                                                       // 200d: bd 1b 20    ..
    pha                                                               // 2010: 48          H
    lda l2018,x                                                       // 2011: bd 18 20    ..
    pha                                                               // 2014: 48          H
    lda #0                                                            // 2015: a9 00       ..
return_1
    rts                                                               // 2017: 60          `

// The low bytes of a jump table of 3 entries (each the address minus 1, for the RTS at $2017)
l2018
    .byt <(sub_c201e - 1)                                             // 2018: 1d          .
    .byt <(sub_c2024 - 1)                                             // 2019: 23          #
    .byt <(sub_c202a - 1)                                             // 201a: 29          )
// The high bytes of the jump table
l201b
    .byt >(sub_c201e - 1)                                             // 201b: 20
    .byt >(sub_c2024 - 1)                                             // 201c: 20
    .byt >(sub_c202a - 1)                                             // 201d: 20

sub_c201e
    lda #$41 // 'A'                                                   // 201e: a9 41       .A
    sta l0400                                                         // 2020: 8d 00 04    ...
    rts                                                               // 2023: 60          `

sub_c2024
    lda #$42 // 'B'                                                   // 2024: a9 42       .B
    sta l0401                                                         // 2026: 8d 01 04    ...
    rts                                                               // 2029: 60          `

sub_c202a
    lda #$43 // 'C'                                                   // 202a: a9 43       .C
    sta l0402                                                         // 202c: 8d 02 04    ...
    rts                                                               // 202f: 60          `

pydis_end

#if ((sub_c201e - 1) & $ff) <> $1d
#error Assertion failed: <(sub_c201e - 1) == $1d
#endif
#if ((sub_c2024 - 1) & $ff) <> $23
#error Assertion failed: <(sub_c2024 - 1) == $23
#endif
#if ((sub_c202a - 1) & $ff) <> $29
#error Assertion failed: <(sub_c202a - 1) == $29
#endif
#if (((sub_c201e - 1) >> 8) & $ff) <> $20
#error Assertion failed: >(sub_c201e - 1) == $20
#endif
#if (((sub_c2024 - 1) >> 8) & $ff) <> $20
#error Assertion failed: >(sub_c2024 - 1) == $20
#endif
#if (((sub_c202a - 1) >> 8) & $ff) <> $20
#error Assertion failed: >(sub_c202a - 1) == $20
#endif

// Automatically generated labels:
//     l0070
//     l0400
//     l0401
//     l0402
//     l2018
//     l201b
//     return_1
//     return_2
//     sub_c200d
//     sub_c201e
//     sub_c2024
//     sub_c202a

// Stats:
//
//     Total size (Code + Data) = 48 bytes
//     Code                     = 42 bytes (88%)
//     Data                     = 6 bytes (12%)
//
//     Number of instructions   = 22
//     Number of data bytes     = 6 bytes
//     Number of data words     = 0 bytes
//     Number of string bytes   = 0 bytes
//     Number of strings        = 0

