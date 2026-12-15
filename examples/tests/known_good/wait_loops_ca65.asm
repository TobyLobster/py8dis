; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Constants
inkey_key_space = 157
osbyte_inkey    = 129
osbyte_vsync    = 19

; Memory locations

; Zero page ($0000-$00ff)
count   = $0070
inner   = $0071
limit   = $0072
count2  = $0073

; MOS entry points ($ffb3-$fff9)
OSBYTE  = $fff4

    .org $2000

pydis_start:
start:
    ldx #$19                                                          ; 2000: a2 19       ..
    ; Wait for 25 vertical syncs (about 0.5 seconds)
; $2002 referenced 1 time by $200c
loop_c2002:
    txa                                                               ; 2002: 8a          .
    pha                                                               ; 2003: 48          H
    lda #osbyte_vsync                                                 ; 2004: a9 13       ..
    jsr OSBYTE                                                        ; 2006: 20 f4 ff     .. ; Wait for vertical sync
    pla                                                               ; 2009: 68          h
    tax                                                               ; 200a: aa          .
    dex                                                               ; 200b: ca          .
    bne loop_c2002                                                    ; 200c: d0 f4       ..
    lda #$32 ; '2'                                                    ; 200e: a9 32       .2
    sta count                                                         ; 2010: 85 70       .p
    ; Wait for 50 vertical syncs (about 1 second)
; $2012 referenced 1 time by $2019
loop_c2012:
    lda #osbyte_vsync                                                 ; 2012: a9 13       ..
    jsr OSBYTE                                                        ; 2014: 20 f4 ff     .. ; Wait for vertical sync
    dec count                                                         ; 2017: c6 70       .p
    bne loop_c2012                                                    ; 2019: d0 f7       ..
    lda #$0a                                                          ; 201b: a9 0a       ..
    sta count                                                         ; 201d: 85 70       .p
    ; Wait for 11 vertical syncs (about 0.22 seconds)
; $201f referenced 1 time by $2026
loop_c201f:
    lda #osbyte_vsync                                                 ; 201f: a9 13       ..
    jsr OSBYTE                                                        ; 2021: 20 f4 ff     .. ; Wait for vertical sync
    dec count                                                         ; 2024: c6 70       .p
    bpl loop_c201f                                                    ; 2026: 10 f7       ..
    lda #4                                                            ; 2028: a9 04       ..
    sta count                                                         ; 202a: 85 70       .p
    ; Wait for 8 vertical syncs (about 0.16 seconds)
; $202c referenced 1 time by $2036
loop_c202c:
    lda #osbyte_vsync                                                 ; 202c: a9 13       ..
    jsr OSBYTE                                                        ; 202e: 20 f4 ff     .. ; Wait for vertical sync
    jsr OSBYTE                                                        ; 2031: 20 f4 ff     .. ; Wait for vertical sync
    dec count                                                         ; 2034: c6 70       .p
    bne loop_c202c                                                    ; 2036: d0 f4       ..
    lda #0                                                            ; 2038: a9 00       ..
    sta count                                                         ; 203a: 85 70       .p
    ; Wait for 30 vertical syncs (about 0.6 seconds)
; $203c referenced 1 time by $2047
loop_c203c:
    lda #osbyte_vsync                                                 ; 203c: a9 13       ..
    jsr OSBYTE                                                        ; 203e: 20 f4 ff     .. ; Wait for vertical sync
    inc count                                                         ; 2041: e6 70       .p
    lda count                                                         ; 2043: a5 70       .p
    cmp #$1e                                                          ; 2045: c9 1e       ..
    bne loop_c203c                                                    ; 2047: d0 f3       ..
    lda #$0f                                                          ; 2049: a9 0f       ..
    sta count                                                         ; 204b: 85 70       .p
    ; Wait for 15 vertical syncs (about 0.3 seconds)
; $204d referenced 1 time by $2052
loop_c204d:
    jsr sub_c20c6                                                     ; 204d: 20 c6 20     .
    dec count                                                         ; 2050: c6 70       .p
    bne loop_c204d                                                    ; 2052: d0 f9       ..
    lda #3                                                            ; 2054: a9 03       ..
    sta count                                                         ; 2056: 85 70       .p
    ; Wait for 30 vertical syncs (about 0.6 seconds)
; $2058 referenced 1 time by $2067
loop_c2058:
    lda #$0a                                                          ; 2058: a9 0a       ..
    sta inner                                                         ; 205a: 85 71       .q
; $205c referenced 1 time by $2063
loop_c205c:
    lda #osbyte_vsync                                                 ; 205c: a9 13       ..
    jsr OSBYTE                                                        ; 205e: 20 f4 ff     .. ; Wait for vertical sync
    dec inner                                                         ; 2061: c6 71       .q
    bne loop_c205c                                                    ; 2063: d0 f7       ..
    dec count                                                         ; 2065: c6 70       .p
    bne loop_c2058                                                    ; 2067: d0 ef       ..
    lda #$64 ; 'd'                                                    ; 2069: a9 64       .d
    jsr sub_c20b0                                                     ; 206b: 20 b0 20     .
    lda #$19                                                          ; 206e: a9 19       ..
    jsr sub_c20b0                                                     ; 2070: 20 b0 20     .
    lda #7                                                            ; 2073: a9 07       ..
    sta count2                                                        ; 2075: 85 73       .s
    jsr c20bc                                                         ; 2077: 20 bc 20     .
    ldx #5                                                            ; 207a: a2 05       ..
; $207c referenced 1 time by $2082
loop_c207c:
    lda #osbyte_vsync                                                 ; 207c: a9 13       ..
    jsr OSBYTE                                                        ; 207e: 20 f4 ff     .. ; Wait for vertical sync
    dex                                                               ; 2081: ca          .
    bne loop_c207c                                                    ; 2082: d0 f8       ..
    lda #$14                                                          ; 2084: a9 14       ..
    sta count                                                         ; 2086: 85 70       .p
; $2088 referenced 1 time by $209c
loop_c2088:
    lda #osbyte_vsync                                                 ; 2088: a9 13       ..
    jsr OSBYTE                                                        ; 208a: 20 f4 ff     .. ; Wait for vertical sync
    lda #osbyte_inkey                                                 ; 208d: a9 81       ..
    ldx #inkey_key_space                                              ; 208f: a2 9d       ..  ; X=inkey key value
    ldy #$ff                                                          ; 2091: a0 ff       ..
    jsr OSBYTE                                                        ; 2093: 20 f4 ff     .. ; Is the 'SPACE' key pressed?
    cpx #$ff                                                          ; 2096: e0 ff       ..  ; X and Y contain $ff if the key is pressed
    beq return_1                                                      ; 2098: f0 15       ..
    dec count                                                         ; 209a: c6 70       .p
    bne loop_c2088                                                    ; 209c: d0 ea       ..
    lda #0                                                            ; 209e: a9 00       ..
    sta count                                                         ; 20a0: 85 70       .p
    ; Call OSBYTE limit times (0 for 256), with A = osbyte_vsync
; $20a2 referenced 1 time by $20ad
loop_c20a2:
    lda #osbyte_vsync                                                 ; 20a2: a9 13       ..
    jsr OSBYTE                                                        ; 20a4: 20 f4 ff     .. ; Wait for vertical sync
    inc count                                                         ; 20a7: e6 70       .p
    lda count                                                         ; 20a9: a5 70       .p
    cmp limit                                                         ; 20ab: c5 72       .r
    bne loop_c20a2                                                    ; 20ad: d0 f3       ..
; $20af referenced 1 time by $2098
return_1:
    rts                                                               ; 20af: 60          `

; $20b0 referenced 2 times by $206b, $2070
sub_c20b0:
    ; On Entry:
    ;     A: $19 or $64
    sta count                                                         ; 20b0: 85 70       .p
    ; Wait for A vertical syncs (0 for 256)
; $20b2 referenced 1 time by $20b9
loop_c20b2:
    lda #osbyte_vsync                                                 ; 20b2: a9 13       ..
    jsr OSBYTE                                                        ; 20b4: 20 f4 ff     .. ; Wait for vertical sync
    dec count                                                         ; 20b7: c6 70       .p
    bne loop_c20b2                                                    ; 20b9: d0 f7       ..
    rts                                                               ; 20bb: 60          `

; $20bc referenced 2 times by $2077, $20c3
c20bc:
    ; On Entry:
    ;     count2 is an input
    ; Wait for N vertical syncs, N being count2 (0 for 256)
    lda #osbyte_vsync                                                 ; 20bc: a9 13       ..
    jsr OSBYTE                                                        ; 20be: 20 f4 ff     .. ; Wait for vertical sync
    dec count2                                                        ; 20c1: c6 73       .s
    bne c20bc                                                         ; 20c3: d0 f7       ..
    rts                                                               ; 20c5: 60          `

; $20c6 referenced 1 time by $204d
sub_c20c6:
    lda #osbyte_vsync                                                 ; 20c6: a9 13       ..
    jsr OSBYTE                                                        ; 20c8: 20 f4 ff     .. ; Wait for vertical sync
    rts                                                               ; 20cb: 60          `

pydis_end:


; Label references by decreasing frequency:
;     count:       20
;     OSBYTE:      14
;     c20bc:        2
;     count2:       2
;     inner:        2
;     sub_c20b0:    2
;     limit:        1
;     loop_c2002:   1
;     loop_c2012:   1
;     loop_c201f:   1
;     loop_c202c:   1
;     loop_c203c:   1
;     loop_c204d:   1
;     loop_c2058:   1
;     loop_c205c:   1
;     loop_c207c:   1
;     loop_c2088:   1
;     loop_c20a2:   1
;     loop_c20b2:   1
;     return_1:     1
;     sub_c20c6:    1

; Automatically generated labels:
;     c20bc
;     loop_c2002
;     loop_c2012
;     loop_c201f
;     loop_c202c
;     loop_c203c
;     loop_c204d
;     loop_c2058
;     loop_c205c
;     loop_c207c
;     loop_c2088
;     loop_c20a2
;     loop_c20b2
;     return_1
;     sub_c20b0
;     sub_c20c6

; Stats:
;
;     Total size (Code + Data) = 204 bytes
;     Code                     = 204 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 98
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

