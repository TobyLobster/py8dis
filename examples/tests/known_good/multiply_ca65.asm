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
values_low  = $2500
values_high = $2510

    .org $2000

pydis_start:
start:
    .word sub_c2018, sub_c2020, sub_c2029, sub_c2033, sub_c2041       ; 2000: 18 20 20... .
    .word sub_c2056, sub_c206c, sub_c2079, sub_c2085, sub_c208a       ; 200a: 56 20 6c... V l
    .word sub_c2090, sub_c209a                                        ; 2014: 90 20 9a... . .

sub_c2018:
    ; Multiply A by 10
    sta t                                                             ; 2018: 85 72       .r
    asl                                                               ; 201a: 0a          .
    asl                                                               ; 201b: 0a          .
    adc t                                                             ; 201c: 65 72       er
    asl                                                               ; 201e: 0a          .
    rts                                                               ; 201f: 60          `

sub_c2020:
    ; Multiply m by 5
    lda m                                                             ; 2020: a5 73       .s
    asl                                                               ; 2022: 0a          .
    asl                                                               ; 2023: 0a          .
    adc m                                                             ; 2024: 65 73       es
    sta m                                                             ; 2026: 85 73       .s
    rts                                                               ; 2028: 60          `

sub_c2029:
    ; Set A to Y * 7
    sty t                                                             ; 2029: 84 72       .r
    tya                                                               ; 202b: 98          .
    asl                                                               ; 202c: 0a          .
    asl                                                               ; 202d: 0a          .
    asl                                                               ; 202e: 0a          .
    sec                                                               ; 202f: 38          8
    sbc t                                                             ; 2030: e5 72       .r
    rts                                                               ; 2032: 60          `

sub_c2033:
    ; Set hi:A to A * 8 (16 bits)
    ldy #0                                                            ; 2033: a0 00       ..
    sty hi                                                            ; 2035: 84 76       .v
    asl                                                               ; 2037: 0a          .
    rol hi                                                            ; 2038: 26 76       &v
    asl                                                               ; 203a: 0a          .
    rol hi                                                            ; 203b: 26 76       &v
    asl                                                               ; 203d: 0a          .
    rol hi                                                            ; 203e: 26 76       &v
    rts                                                               ; 2040: 60          `

sub_c2041:
    ; Set ptr to A * 4 + table (16 bits)
    ldy #0                                                            ; 2041: a0 00       ..
    sty l0071                                                         ; 2043: 84 71       .q
    asl                                                               ; 2045: 0a          .
    rol l0071                                                         ; 2046: 26 71       &q
    asl                                                               ; 2048: 0a          .
    rol l0071                                                         ; 2049: 26 71       &q
    adc #<table                                                       ; 204b: 69 00       i.
    sta ptr                                                           ; 204d: 85 70       .p
    lda l0071                                                         ; 204f: a5 71       .q
    adc #>table                                                       ; 2051: 69 24       i$
    sta l0071                                                         ; 2053: 85 71       .q
    rts                                                               ; 2055: 60          `

sub_c2056:
    ; Multiply n by 5 (16 bits)
    ldx l0075                                                         ; 2056: a6 75       .u
    lda n                                                             ; 2058: a5 74       .t
    asl n                                                             ; 205a: 06 74       .t
    rol l0075                                                         ; 205c: 26 75       &u
    asl n                                                             ; 205e: 06 74       .t
    rol l0075                                                         ; 2060: 26 75       &u
    adc n                                                             ; 2062: 65 74       et
    sta n                                                             ; 2064: 85 74       .t
    txa                                                               ; 2066: 8a          .
    adc l0075                                                         ; 2067: 65 75       eu
    sta l0075                                                         ; 2069: 85 75       .u
    rts                                                               ; 206b: 60          `

sub_c206c:
    ; Set hi:A to (X - 1) * 4 (16 bits)
    lda #0                                                            ; 206c: a9 00       ..
    sta hi                                                            ; 206e: 85 76       .v
    dex                                                               ; 2070: ca          .
    txa                                                               ; 2071: 8a          .
    asl                                                               ; 2072: 0a          .
    rol hi                                                            ; 2073: 26 76       &v
    asl                                                               ; 2075: 0a          .
    rol hi                                                            ; 2076: 26 76       &v
    rts                                                               ; 2078: 60          `

sub_c2079:
    ; Add m * 10 to A
    sta u                                                             ; 2079: 85 77       .w
    lda m                                                             ; 207b: a5 73       .s
    asl                                                               ; 207d: 0a          .
    asl                                                               ; 207e: 0a          .
    adc m                                                             ; 207f: 65 73       es
    asl                                                               ; 2081: 0a          .
    adc u                                                             ; 2082: 65 77       ew
    rts                                                               ; 2084: 60          `

sub_c2085:
    asl                                                               ; 2085: 0a          .
    asl                                                               ; 2086: 0a          .
    asl                                                               ; 2087: 0a          .
    asl                                                               ; 2088: 0a          .
    rts                                                               ; 2089: 60          `

sub_c208a:
    asl                                                               ; 208a: 0a          .
    and #$f0                                                          ; 208b: 29 f0       ).
    asl                                                               ; 208d: 0a          .
    asl                                                               ; 208e: 0a          .
    rts                                                               ; 208f: 60          `

sub_c2090:
    ; Set A to A * 10 + digit_zero
    sta t                                                             ; 2090: 85 72       .r
    asl                                                               ; 2092: 0a          .
    asl                                                               ; 2093: 0a          .
    adc t                                                             ; 2094: 65 72       er
    asl                                                               ; 2096: 0a          .
    adc #digit_zero                                                   ; 2097: 69 30       i0
    rts                                                               ; 2099: 60          `

sub_c209a:
    ; Set A:X to A * 8 + values,Y (16 bits)
    ldy #0                                                            ; 209a: a0 00       ..
    sty hi                                                            ; 209c: 84 76       .v
    asl                                                               ; 209e: 0a          .
    rol hi                                                            ; 209f: 26 76       &v
    asl                                                               ; 20a1: 0a          .
    rol hi                                                            ; 20a2: 26 76       &v
    asl                                                               ; 20a4: 0a          .
    rol hi                                                            ; 20a5: 26 76       &v
    ldy u                                                             ; 20a7: a4 77       .w
    clc                                                               ; 20a9: 18          .   ; Redundant instruction?
    adc values_low,y                                                  ; 20aa: 79 00 25    y.%
    tax                                                               ; 20ad: aa          .
    lda hi                                                            ; 20ae: a5 76       .v
    adc values_high,y                                                 ; 20b0: 79 10 25    y.%
    rts                                                               ; 20b3: 60          `

pydis_end:

.assert (<table) = $00, error, "Assertion failed: <table = $00"
.assert (>table) = $24, error, "Assertion failed: >table = $24"
.assert (sub_c2018) = $2018, error, "Assertion failed: sub_c2018 = $2018"
.assert (sub_c2020) = $2020, error, "Assertion failed: sub_c2020 = $2020"
.assert (sub_c2029) = $2029, error, "Assertion failed: sub_c2029 = $2029"
.assert (sub_c2033) = $2033, error, "Assertion failed: sub_c2033 = $2033"
.assert (sub_c2041) = $2041, error, "Assertion failed: sub_c2041 = $2041"
.assert (sub_c2056) = $2056, error, "Assertion failed: sub_c2056 = $2056"
.assert (sub_c206c) = $206c, error, "Assertion failed: sub_c206c = $206c"
.assert (sub_c2079) = $2079, error, "Assertion failed: sub_c2079 = $2079"
.assert (sub_c2085) = $2085, error, "Assertion failed: sub_c2085 = $2085"
.assert (sub_c208a) = $208a, error, "Assertion failed: sub_c208a = $208a"
.assert (sub_c2090) = $2090, error, "Assertion failed: sub_c2090 = $2090"
.assert (sub_c209a) = $209a, error, "Assertion failed: sub_c209a = $209a"

; Automatically generated labels:
;     l0071
;     l0075
;     sub_c2018
;     sub_c2020
;     sub_c2029
;     sub_c2033
;     sub_c2041
;     sub_c2056
;     sub_c206c
;     sub_c2079
;     sub_c2085
;     sub_c208a
;     sub_c2090
;     sub_c209a

; Stats:
;
;     Total size (Code + Data) = 180 bytes
;     Code                     = 156 bytes (87%)
;     Data                     = 24 bytes (13%)
;
;     Number of instructions   = 102
;     Number of data bytes     = 0 bytes
;     Number of data words     = 24 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

