; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
count   = $0070
lo      = $0071
limit   = $0072

; Language workspace ($0400-$07ff)
l0600   = $0600

; User memory ($0e00-$7fff)
l3000   = $3000
l3100   = $3100
l3103   = $3103
l3104   = $3104

; MOS entry points ($ffb3-$fff9)
OSWRCH  = $ffee

    .org $2000

pydis_start:
start:
    ; Call quiet 7 times
    ldx #8                                                            ; 2000: a2 08       ..
    jmp c2008                                                         ; 2002: 4c 08 20    L.

loop_c2005:
    jsr quiet                                                         ; 2005: 20 b1 20     .
c2008:
    dex                                                               ; 2008: ca          .
    bne loop_c2005                                                    ; 2009: d0 fa       ..
    jsr first                                                         ; 200b: 20 a4 20     .
    ; Call quiet N-1 times, N being count (0 for 256)
    jmp c2014                                                         ; 200e: 4c 14 20    L.

loop_c2011:
    jsr quiet                                                         ; 2011: 20 b1 20     .
c2014:
    dec count                                                         ; 2014: c6 70       .p
    bne loop_c2011                                                    ; 2016: d0 f9       ..
    ldx lo                                                            ; 2018: a6 71       .q
    ; Call draw_row X-1 times (0 for 256), with X counting down to 1
    jmp c2020                                                         ; 201a: 4c 20 20    L

loop_c201d:
    jsr draw_row                                                      ; 201d: 20 aa 20     .
c2020:
    dex                                                               ; 2020: ca          .
    bne loop_c201d                                                    ; 2021: d0 fa       ..
    lda #5                                                            ; 2023: a9 05       ..
    sta count                                                         ; 2025: 85 70       .p
    ; Call quiet 5 times
loop_c2027:
    jsr quiet                                                         ; 2027: 20 b1 20     .
    dec count                                                         ; 202a: c6 70       .p
    lda count                                                         ; 202c: a5 70       .p
    bne loop_c2027                                                    ; 202e: d0 f7       ..
    lda #0                                                            ; 2030: a9 00       ..
    sta count                                                         ; 2032: 85 70       .p
    ; Call use_count 4 times, with count from 0 up to 3
loop_c2034:
    jsr use_count                                                     ; 2034: 20 b7 20     .
    inc count                                                         ; 2037: e6 70       .p
    ldx count                                                         ; 2039: a6 70       .p
    cpx #4                                                            ; 203b: e0 04       ..
    bne loop_c2034                                                    ; 203d: d0 f5       ..
    lda #3                                                            ; 203f: a9 03       ..
    sta count                                                         ; 2041: 85 70       .p
    ; Call use_count 3 times, with count from 2 down to 0
loop_c2043:
    dec count                                                         ; 2043: c6 70       .p
    jsr use_count                                                     ; 2045: 20 b7 20     .
    lda count                                                         ; 2048: a5 70       .p
    bne loop_c2043                                                    ; 204a: d0 f7       ..
    ; Call quiet limit-count times (0 for 256)
loop_c204c:
    jsr quiet                                                         ; 204c: 20 b1 20     .
    inc count                                                         ; 204f: e6 70       .p
    lda count                                                         ; 2051: a5 70       .p
    cmp limit                                                         ; 2053: c5 72       .r
    bne loop_c204c                                                    ; 2055: d0 f5       ..
    lda #0                                                            ; 2057: a9 00       ..
    sta count                                                         ; 2059: 85 70       .p
    ; Call quiet limit times (once if it's 0)
loop_c205b:
    jsr quiet                                                         ; 205b: 20 b1 20     .
    inc count                                                         ; 205e: e6 70       .p
    lda count                                                         ; 2060: a5 70       .p
    cmp limit                                                         ; 2062: c5 72       .r
    bcc loop_c205b                                                    ; 2064: 90 f5       ..
    ; Call draw_row 8 times, with X from $0e down to 0 in steps of 2
    ldx #$0e                                                          ; 2066: a2 0e       ..
loop_c2068:
    jsr draw_row                                                      ; 2068: 20 aa 20     .
    dex                                                               ; 206b: ca          .
    dex                                                               ; 206c: ca          .
    bpl loop_c2068                                                    ; 206d: 10 f9       ..
    ldx lo                                                            ; 206f: a6 71       .q
    ; Call quiet X/2 times (X even, 0 for 256)
loop_c2071:
    jsr quiet                                                         ; 2071: 20 b1 20     .
    dex                                                               ; 2074: ca          .
    dex                                                               ; 2075: ca          .
    bne loop_c2071                                                    ; 2076: d0 f9       ..
loop_c2078:
    jsr clobber_limit                                                 ; 2078: 20 bd 20     .
    inc count                                                         ; 207b: e6 70       .p
    lda count                                                         ; 207d: a5 70       .p
    cmp limit                                                         ; 207f: c5 72       .r
    bne loop_c2078                                                    ; 2081: d0 f5       ..
    lda lo                                                            ; 2083: a5 71       .q
    sta limit                                                         ; 2085: 85 72       .r
    ; Print the limit characters at l0600 (once if it's 0)
    ldx #0                                                            ; 2087: a2 00       ..
loop_c2089:
    lda l0600,x                                                       ; 2089: bd 00 06    ...
    jsr OSWRCH                                                        ; 208c: 20 ee ff     .. ; Write character A
    inx                                                               ; 208f: e8          .
    cpx limit                                                         ; 2090: e4 72       .r
    bcc loop_c2089                                                    ; 2092: 90 f5       ..
    ldy #4                                                            ; 2094: a0 04       ..
    lda lo                                                            ; 2096: a5 71       .q
    beq c20a0                                                         ; 2098: f0 06       ..
    jmp c20a0                                                         ; 209a: 4c a0 20    L.

loop_c209d:
    jsr quiet                                                         ; 209d: 20 b1 20     .
c20a0:
    dey                                                               ; 20a0: 88          .
    bne loop_c209d                                                    ; 20a1: d0 fa       ..
    rts                                                               ; 20a3: 60          `

first:
    lda #0                                                            ; 20a4: a9 00       ..
    sta l3104                                                         ; 20a6: 8d 04 31    ..1
    rts                                                               ; 20a9: 60          `

draw_row:
    ; On Entry:
    ;     X is an input
    ; On Exit:
    ;     X is preserved
    lda table,x                                                       ; 20aa: bd c2 20    ..
    sta l3000,x                                                       ; 20ad: 9d 00 30    ..0
    rts                                                               ; 20b0: 60          `

quiet:
    ; On Exit:
    ;     X and Y are preserved
    lda #0                                                            ; 20b1: a9 00       ..
    sta l3100                                                         ; 20b3: 8d 00 31    ..1
    rts                                                               ; 20b6: 60          `

use_count:
    ; On Entry:
    ;     count is an input
    lda count                                                         ; 20b7: a5 70       .p
    sta l3103                                                         ; 20b9: 8d 03 31    ..1
    rts                                                               ; 20bc: 60          `

clobber_limit:
    ; On Exit:
    ;     limit: 0
    lda #0                                                            ; 20bd: a9 00       ..
    sta limit                                                         ; 20bf: 85 72       .r
    rts                                                               ; 20c1: 60          `

table:
    .byte   1, 2, 3, 4, 5, 6, 7, 8, 9, $0a, $0b, $0c, $0d, $0e, $0f   ; 20c2: 01 02 03... ...
    .byte $10                                                         ; 20d1: 10          .
pydis_end:


; Automatically generated labels:
;     c2008
;     c2014
;     c2020
;     c20a0
;     l0600
;     l3000
;     l3100
;     l3103
;     l3104
;     loop_c2005
;     loop_c2011
;     loop_c201d
;     loop_c2027
;     loop_c2034
;     loop_c2043
;     loop_c204c
;     loop_c205b
;     loop_c2068
;     loop_c2071
;     loop_c2078
;     loop_c2089
;     loop_c209d

; Stats:
;
;     Total size (Code + Data) = 210 bytes
;     Code                     = 194 bytes (92%)
;     Data                     = 16 bytes (8%)
;
;     Number of instructions   = 92
;     Number of data bytes     = 16 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

