; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
l0070   = $0070
l0071   = $0071
l0072   = $0072
l0073   = $0073
l0074   = $0074
l0075   = $0075
l0076   = $0076

    .org $2000

pydis_start:
start:
    jsr sub_c200d                                                     ; 2000: 20 0d 20     .
    jsr sub_c202c                                                     ; 2003: 20 2c 20     ,
    jsr sub_c2036                                                     ; 2006: 20 36 20     6
    jsr sub_c2048                                                     ; 2009: 20 48 20     H
    rts                                                               ; 200c: 60          `

sub_c200d:
    ; On Entry:
    ;     l0070 is an input
    lda l0070                                                         ; 200d: a5 70       .p
    tax                                                               ; 200f: aa          .
    cmp #3                                                            ; 2010: c9 03       ..
    bcs return_1                                                      ; 2012: b0 08       ..
    lda l2020,x                                                       ; 2014: bd 20 20    .
    pha                                                               ; 2017: 48          H
    lda l201d,x                                                       ; 2018: bd 1d 20    ..
    pha                                                               ; 201b: 48          H
return_1:
    rts                                                               ; 201c: 60          `

; The low bytes of a jump table of 3 entries (each the address minus 1, for the RTS at $201c)
l201d:
    .byte <(sub_c2023 - 1)                                            ; 201d: 22          "
    .byte <(sub_c2026 - 1)                                            ; 201e: 25          %
    .byte <(sub_c2029 - 1)                                            ; 201f: 28          (
; The high bytes of the jump table
l2020:
    .byte >(sub_c2023 - 1)                                            ; 2020: 20
    .byte >(sub_c2026 - 1)                                            ; 2021: 20
    .byte >(sub_c2029 - 1)                                            ; 2022: 20

sub_c2023:
    lda #0                                                            ; 2023: a9 00       ..
    rts                                                               ; 2025: 60          `

sub_c2026:
    lda #1                                                            ; 2026: a9 01       ..
    rts                                                               ; 2028: 60          `

sub_c2029:
    lda #2                                                            ; 2029: a9 02       ..
    rts                                                               ; 202b: 60          `

sub_c202c:
    ; On Entry:
    ;     l0071 is an input
    lda l0071                                                         ; 202c: a5 71       .q
    tay                                                               ; 202e: a8          .
    bne return_2                                                      ; 202f: d0 04       ..
    eor #$ff                                                          ; 2031: 49 ff       I.  ; A=$ff
    sta l0072                                                         ; 2033: 85 72       .r
return_2:
    rts                                                               ; 2035: 60          `

sub_c2036:
    ; On Entry:
    ;     l0073 is an input
    ldx l0073                                                         ; 2036: a6 73       .s
    txa                                                               ; 2038: 8a          .
    tay                                                               ; 2039: a8          .
    cpy #4                                                            ; 203a: c0 04       ..
    bcs return_3                                                      ; 203c: b0 05       ..
    lda l2044,x                                                       ; 203e: bd 44 20    .D
    sta l0074                                                         ; 2041: 85 74       .t
return_3:
    rts                                                               ; 2043: 60          `

; A table of 4 bytes, indexed by X (0 to 3), read at $203e
l2044:
    .byte $0a, $14, $1e, $28                                          ; 2044: 0a 14 1e... ...

sub_c2048:
    ; On Entry:
    ;     l0075 is an input
    lda l0075                                                         ; 2048: a5 75       .u
    tax                                                               ; 204a: aa          .
    inx                                                               ; 204b: e8          .
    cmp #2                                                            ; 204c: c9 02       ..
    bcs return_4                                                      ; 204e: b0 05       ..
    lda l2056,x                                                       ; 2050: bd 56 20    .V
    sta l0076                                                         ; 2053: 85 76       .v
return_4:
    rts                                                               ; 2055: 60          `

l2056:
    .byte 1, 2, 3                                                     ; 2056: 01 02 03    ...
pydis_end:

.assert (<(sub_c2023 - 1)) = $22, error, "Assertion failed: <(sub_c2023 - 1) = $22"
.assert (<(sub_c2026 - 1)) = $25, error, "Assertion failed: <(sub_c2026 - 1) = $25"
.assert (<(sub_c2029 - 1)) = $28, error, "Assertion failed: <(sub_c2029 - 1) = $28"
.assert (>(sub_c2023 - 1)) = $20, error, "Assertion failed: >(sub_c2023 - 1) = $20"
.assert (>(sub_c2026 - 1)) = $20, error, "Assertion failed: >(sub_c2026 - 1) = $20"
.assert (>(sub_c2029 - 1)) = $20, error, "Assertion failed: >(sub_c2029 - 1) = $20"

; Automatically generated labels:
;     l0070
;     l0071
;     l0072
;     l0073
;     l0074
;     l0075
;     l0076
;     l201d
;     l2020
;     l2044
;     l2056
;     return_1
;     return_2
;     return_3
;     return_4
;     sub_c200d
;     sub_c2023
;     sub_c2026
;     sub_c2029
;     sub_c202c
;     sub_c2036
;     sub_c2048

; Stats:
;
;     Total size (Code + Data) = 89 bytes
;     Code                     = 76 bytes (85%)
;     Data                     = 13 bytes (15%)
;
;     Number of instructions   = 42
;     Number of data bytes     = 13 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

