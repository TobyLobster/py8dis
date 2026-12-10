; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
score   = $0070
l0071   = $0071
l0072   = $0072
time    = $0073
l0074   = $0074
lives   = $0075
points  = $0076
total   = $0077
l0078   = $0078
first   = $0079
l007a   = $007a
second  = $007b
l007c   = $007c
bonus   = $007d
flag    = $007e

    .org $2000

pydis_start:
start:
    ; Increment lives (2 digits, BCD)
    sed                                                               ; 2000: f8          .
    clc                                                               ; 2001: 18          .
    lda lives                                                         ; 2002: a5 75       .u
    adc #1                                                            ; 2004: 69 01       i.
    sta lives                                                         ; 2006: 85 75       .u
    cld                                                               ; 2008: d8          .
    ; Add 25 to score (6 digits, BCD)
    sed                                                               ; 2009: f8          .
    clc                                                               ; 200a: 18          .
    lda score                                                         ; 200b: a5 70       .p
    adc #$25 ; '%'                                                    ; 200d: 69 25       i%
    sta score                                                         ; 200f: 85 70       .p
    lda l0071                                                         ; 2011: a5 71       .q
    adc #0                                                            ; 2013: 69 00       i.
    sta l0071                                                         ; 2015: 85 71       .q
    lda l0072                                                         ; 2017: a5 72       .r
    adc #0                                                            ; 2019: 69 00       i.
    sta l0072                                                         ; 201b: 85 72       .r
    cld                                                               ; 201d: d8          .
    ; Add 150 to score (6 digits, BCD)
    sed                                                               ; 201e: f8          .
    clc                                                               ; 201f: 18          .
    lda score                                                         ; 2020: a5 70       .p
    adc #$50 ; 'P'                                                    ; 2022: 69 50       iP
    sta score                                                         ; 2024: 85 70       .p
    lda l0071                                                         ; 2026: a5 71       .q
    adc #1                                                            ; 2028: 69 01       i.
    sta l0071                                                         ; 202a: 85 71       .q
    lda l0072                                                         ; 202c: a5 72       .r
    adc #0                                                            ; 202e: 69 00       i.
    sta l0072                                                         ; 2030: 85 72       .r
    cld                                                               ; 2032: d8          .
    ; Add the byte at points to score (6 digits, BCD)
    sed                                                               ; 2033: f8          .
    clc                                                               ; 2034: 18          .
    lda score                                                         ; 2035: a5 70       .p
    adc points                                                        ; 2037: 65 76       ev
    sta score                                                         ; 2039: 85 70       .p
    lda l0071                                                         ; 203b: a5 71       .q
    adc #0                                                            ; 203d: 69 00       i.
    sta l0071                                                         ; 203f: 85 71       .q
    lda l0072                                                         ; 2041: a5 72       .r
    adc #0                                                            ; 2043: 69 00       i.
    sta l0072                                                         ; 2045: 85 72       .r
    cld                                                               ; 2047: d8          .
    ldy flag                                                          ; 2048: a4 7e       .~
    ; Add table,Y (4 digits) to score (6 digits, BCD)
    sed                                                               ; 204a: f8          .
    clc                                                               ; 204b: 18          .
    lda score                                                         ; 204c: a5 70       .p
    adc table,y                                                       ; 204e: 79 bb 20    y.
    sta score                                                         ; 2051: 85 70       .p
    lda l0071                                                         ; 2053: a5 71       .q
    adc l20bc,y                                                       ; 2055: 79 bc 20    y.
    sta l0071                                                         ; 2058: 85 71       .q
    lda l0072                                                         ; 205a: a5 72       .r
    adc #0                                                            ; 205c: 69 00       i.
    sta l0072                                                         ; 205e: 85 72       .r
    cld                                                               ; 2060: d8          .
    ; Decrement time (4 digits, BCD)
    sed                                                               ; 2061: f8          .
    sec                                                               ; 2062: 38          8
    lda time                                                          ; 2063: a5 73       .s
    sbc #1                                                            ; 2065: e9 01       ..
    sta time                                                          ; 2067: 85 73       .s
    lda l0074                                                         ; 2069: a5 74       .t
    sbc #0                                                            ; 206b: e9 00       ..
    sta l0074                                                         ; 206d: 85 74       .t
    cld                                                               ; 206f: d8          .
    ; Increment lives (2 digits, BCD)
    sed                                                               ; 2070: f8          .
    sec                                                               ; 2071: 38          8
    lda lives                                                         ; 2072: a5 75       .u
    adc #0                                                            ; 2074: 69 00       i.  ; Carry is set, so adding 1
    sta lives                                                         ; 2076: 85 75       .u
    cld                                                               ; 2078: d8          .
    ; Set total to first + second (4 digits, BCD)
    sed                                                               ; 2079: f8          .
    clc                                                               ; 207a: 18          .
    lda first                                                         ; 207b: a5 79       .y
    adc second                                                        ; 207d: 65 7b       e{
    sta total                                                         ; 207f: 85 77       .w
    lda l007a                                                         ; 2081: a5 7a       .z
    adc l007c                                                         ; 2083: 65 7c       e|
    sta l0078                                                         ; 2085: 85 78       .x
    cld                                                               ; 2087: d8          .
    ; Add the byte at bonus to time (4 digits, BCD)
    lda bonus                                                         ; 2088: a5 7d       .}
    sed                                                               ; 208a: f8          .
    clc                                                               ; 208b: 18          .
    adc time                                                          ; 208c: 65 73       es
    sta time                                                          ; 208e: 85 73       .s
    lda l0074                                                         ; 2090: a5 74       .t
    adc #0                                                            ; 2092: 69 00       i.
    sta l0074                                                         ; 2094: 85 74       .t
    cld                                                               ; 2096: d8          .
    sed                                                               ; 2097: f8          .
    lda #0                                                            ; 2098: a9 00       ..
    sta flag                                                          ; 209a: 85 7e       .~
    ; Add 2 to lives (2 digits, BCD)
    clc                                                               ; 209c: 18          .
    lda lives                                                         ; 209d: a5 75       .u
    adc #2                                                            ; 209f: 69 02       i.
    sta lives                                                         ; 20a1: 85 75       .u
    cld                                                               ; 20a3: d8          .
    sed                                                               ; 20a4: f8          .
    clc                                                               ; 20a5: 18          .
    lda time                                                          ; 20a6: a5 73       .s
    adc #1                                                            ; 20a8: 69 01       i.
    sta time                                                          ; 20aa: 85 73       .s
    bcc c20b0                                                         ; 20ac: 90 02       ..
    inc l0074                                                         ; 20ae: e6 74       .t
c20b0:
    cld                                                               ; 20b0: d8          .
    sed                                                               ; 20b1: f8          .
    clc                                                               ; 20b2: 18          .
    lda lives                                                         ; 20b3: a5 75       .u
    adc #$1a                                                          ; 20b5: 69 1a       i.
    sta lives                                                         ; 20b7: 85 75       .u
    cld                                                               ; 20b9: d8          .
    rts                                                               ; 20ba: 60          `

table:
    .byte 0                                                           ; 20bb: 00          .
l20bc:
    .byte 1, $50, 2                                                   ; 20bc: 01 50 02    .P.
pydis_end:


; Automatically generated labels:
;     c20b0
;     l0071
;     l0072
;     l0074
;     l0078
;     l007a
;     l007c
;     l20bc

; Stats:
;
;     Total size (Code + Data) = 191 bytes
;     Code                     = 187 bytes (98%)
;     Data                     = 4 bytes (2%)
;
;     Number of instructions   = 111
;     Number of data bytes     = 4 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

