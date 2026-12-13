; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Constants
digit_zero  = 48

; Memory locations

; Zero page ($0000-$00ff)
ptr     = $0070
l0071   = $0071
t       = $0072
m       = $0073
n       = $0074
l0075   = $0075
hi      = $0076
u       = $0077

; Other
table       = $2400
l2401       = $2401
values_low  = $2500
values_high = $2510

    .org $2000

pydis_start:
start:
    .word sub_c201a, sub_c2022, sub_c202b, sub_c2035, sub_c2043       ; 2000: 1a 20 22... . "
    .word sub_c2058, sub_c206e, sub_c207b, sub_c2087, sub_c208c       ; 200a: 58 20 6e... X n
    .word sub_c2092, sub_c209c, sub_c20b6                             ; 2014: 92 20 9c... . .

sub_c201a:
    ; Multiply A by 10
    sta t                                                             ; 201a: 85 72       .r
    asl                                                               ; 201c: 0a          .
    asl                                                               ; 201d: 0a          .
    adc t                                                             ; 201e: 65 72       er
    asl                                                               ; 2020: 0a          .
    rts                                                               ; 2021: 60          `

sub_c2022:
    ; Multiply m by 5
    lda m                                                             ; 2022: a5 73       .s
    asl                                                               ; 2024: 0a          .
    asl                                                               ; 2025: 0a          .
    adc m                                                             ; 2026: 65 73       es
    sta m                                                             ; 2028: 85 73       .s
    rts                                                               ; 202a: 60          `

sub_c202b:
    ; Set A to Y * 7
    sty t                                                             ; 202b: 84 72       .r
    tya                                                               ; 202d: 98          .
    asl                                                               ; 202e: 0a          .
    asl                                                               ; 202f: 0a          .
    asl                                                               ; 2030: 0a          .
    sec                                                               ; 2031: 38          8
    sbc t                                                             ; 2032: e5 72       .r
    rts                                                               ; 2034: 60          `

sub_c2035:
    ; Set hi:A to A * 8 (16 bits)
    ldy #0                                                            ; 2035: a0 00       ..
    sty hi                                                            ; 2037: 84 76       .v
    asl                                                               ; 2039: 0a          .
    rol hi                                                            ; 203a: 26 76       &v
    asl                                                               ; 203c: 0a          .
    rol hi                                                            ; 203d: 26 76       &v
    asl                                                               ; 203f: 0a          .
    rol hi                                                            ; 2040: 26 76       &v
    rts                                                               ; 2042: 60          `

sub_c2043:
    ; Set ptr to A * 4 + table (16 bits)
    ldy #0                                                            ; 2043: a0 00       ..
    sty l0071                                                         ; 2045: 84 71       .q
    asl                                                               ; 2047: 0a          .
    rol l0071                                                         ; 2048: 26 71       &q
    asl                                                               ; 204a: 0a          .
    rol l0071                                                         ; 204b: 26 71       &q
    adc #<table                                                       ; 204d: 69 00       i.
    sta ptr                                                           ; 204f: 85 70       .p
    lda l0071                                                         ; 2051: a5 71       .q
    adc #>table                                                       ; 2053: 69 24       i$
    sta l0071                                                         ; 2055: 85 71       .q
    rts                                                               ; 2057: 60          `

sub_c2058:
    ; Multiply n by 5 (16 bits)
    ldx l0075                                                         ; 2058: a6 75       .u
    lda n                                                             ; 205a: a5 74       .t
    asl n                                                             ; 205c: 06 74       .t
    rol l0075                                                         ; 205e: 26 75       &u
    asl n                                                             ; 2060: 06 74       .t
    rol l0075                                                         ; 2062: 26 75       &u
    adc n                                                             ; 2064: 65 74       et
    sta n                                                             ; 2066: 85 74       .t
    txa                                                               ; 2068: 8a          .
    adc l0075                                                         ; 2069: 65 75       eu
    sta l0075                                                         ; 206b: 85 75       .u
    rts                                                               ; 206d: 60          `

sub_c206e:
    ; Set hi:A to (X - 1) * 4 (16 bits)
    lda #0                                                            ; 206e: a9 00       ..
    sta hi                                                            ; 2070: 85 76       .v
    dex                                                               ; 2072: ca          .
    txa                                                               ; 2073: 8a          .
    asl                                                               ; 2074: 0a          .
    rol hi                                                            ; 2075: 26 76       &v
    asl                                                               ; 2077: 0a          .
    rol hi                                                            ; 2078: 26 76       &v
    rts                                                               ; 207a: 60          `

sub_c207b:
    ; Add m * 10 to A
    sta u                                                             ; 207b: 85 77       .w
    lda m                                                             ; 207d: a5 73       .s
    asl                                                               ; 207f: 0a          .
    asl                                                               ; 2080: 0a          .
    adc m                                                             ; 2081: 65 73       es
    asl                                                               ; 2083: 0a          .
    adc u                                                             ; 2084: 65 77       ew
    rts                                                               ; 2086: 60          `

sub_c2087:
    asl                                                               ; 2087: 0a          .
    asl                                                               ; 2088: 0a          .
    asl                                                               ; 2089: 0a          .
    asl                                                               ; 208a: 0a          .
    rts                                                               ; 208b: 60          `

sub_c208c:
    asl                                                               ; 208c: 0a          .
    and #$f0                                                          ; 208d: 29 f0       ).
    asl                                                               ; 208f: 0a          .
    asl                                                               ; 2090: 0a          .
    rts                                                               ; 2091: 60          `

sub_c2092:
    ; Set A to A * 10 + digit_zero
    sta t                                                             ; 2092: 85 72       .r
    asl                                                               ; 2094: 0a          .
    asl                                                               ; 2095: 0a          .
    adc t                                                             ; 2096: 65 72       er
    asl                                                               ; 2098: 0a          .
    adc #digit_zero                                                   ; 2099: 69 30       i0
    rts                                                               ; 209b: 60          `

sub_c209c:
    ; Set A:X to A * 8 + values,Y (16 bits)
    ldy #0                                                            ; 209c: a0 00       ..
    sty hi                                                            ; 209e: 84 76       .v
    asl                                                               ; 20a0: 0a          .
    rol hi                                                            ; 20a1: 26 76       &v
    asl                                                               ; 20a3: 0a          .
    rol hi                                                            ; 20a4: 26 76       &v
    asl                                                               ; 20a6: 0a          .
    rol hi                                                            ; 20a7: 26 76       &v
    ldy u                                                             ; 20a9: a4 77       .w
    clc                                                               ; 20ab: 18          .   ; Redundant instruction?
    adc values_low,y                                                  ; 20ac: 79 00 25    y.%
    tax                                                               ; 20af: aa          .
    lda hi                                                            ; 20b0: a5 76       .v
    adc values_high,y                                                 ; 20b2: 79 10 25    y.%
    rts                                                               ; 20b5: 60          `

sub_c20b6:
    ; Set ptr to A * 8 + table,Y + $3200 (16 bits)
    asl                                                               ; 20b6: 0a          .
    asl                                                               ; 20b7: 0a          .
    asl                                                               ; 20b8: 0a          .
    clc                                                               ; 20b9: 18          .
    ldy u                                                             ; 20ba: a4 77       .w
    adc table,y                                                       ; 20bc: 79 00 24    y.$
    sta ptr                                                           ; 20bf: 85 70       .p
    lda l2401,y                                                       ; 20c1: b9 01 24    ..$
    adc #$32 ; '2'                                                    ; 20c4: 69 32       i2
    sta l0071                                                         ; 20c6: 85 71       .q
    ; Set A:n to n * 8 (16 bits)
    lda #0                                                            ; 20c8: a9 00       ..
    asl n                                                             ; 20ca: 06 74       .t
    rol                                                               ; 20cc: 2a          *
    asl n                                                             ; 20cd: 06 74       .t
    rol                                                               ; 20cf: 2a          *
    asl n                                                             ; 20d0: 06 74       .t
    rol                                                               ; 20d2: 2a          *
    tax                                                               ; 20d3: aa          .
    lda (ptr),y                                                       ; 20d4: b1 70       .p
    rts                                                               ; 20d6: 60          `

pydis_end:

.assert (<table) = $00, error, "Assertion failed: <table = $00"
.assert (>table) = $24, error, "Assertion failed: >table = $24"
.assert (sub_c201a) = $201a, error, "Assertion failed: sub_c201a = $201a"
.assert (sub_c2022) = $2022, error, "Assertion failed: sub_c2022 = $2022"
.assert (sub_c202b) = $202b, error, "Assertion failed: sub_c202b = $202b"
.assert (sub_c2035) = $2035, error, "Assertion failed: sub_c2035 = $2035"
.assert (sub_c2043) = $2043, error, "Assertion failed: sub_c2043 = $2043"
.assert (sub_c2058) = $2058, error, "Assertion failed: sub_c2058 = $2058"
.assert (sub_c206e) = $206e, error, "Assertion failed: sub_c206e = $206e"
.assert (sub_c207b) = $207b, error, "Assertion failed: sub_c207b = $207b"
.assert (sub_c2087) = $2087, error, "Assertion failed: sub_c2087 = $2087"
.assert (sub_c208c) = $208c, error, "Assertion failed: sub_c208c = $208c"
.assert (sub_c2092) = $2092, error, "Assertion failed: sub_c2092 = $2092"
.assert (sub_c209c) = $209c, error, "Assertion failed: sub_c209c = $209c"
.assert (sub_c20b6) = $20b6, error, "Assertion failed: sub_c20b6 = $20b6"

; Automatically generated labels:
;     l0071
;     l0075
;     l2401
;     sub_c201a
;     sub_c2022
;     sub_c202b
;     sub_c2035
;     sub_c2043
;     sub_c2058
;     sub_c206e
;     sub_c207b
;     sub_c2087
;     sub_c208c
;     sub_c2092
;     sub_c209c
;     sub_c20b6

; Stats:
;
;     Total size (Code + Data) = 215 bytes
;     Code                     = 189 bytes (88%)
;     Data                     = 26 bytes (12%)
;
;     Number of instructions   = 122
;     Number of data bytes     = 0 bytes
;     Number of data words     = 26 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

