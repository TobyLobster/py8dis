; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
src     = $0070
dst     = $0072
l0073   = $0073
mask    = $0074
count   = $0076
sum     = $0077
zpblock = $0078

    .org $2000

pydis_start:
start:
    ldy #7                                                            ; 2000: a0 07       ..
    ; Exclusive-OR 8 bytes from (src) onto (dst)
loop_c2002:
    lda (src),y                                                       ; 2002: b1 70       .p
    eor (dst),y                                                       ; 2004: 51 72       Qr
    sta (dst),y                                                       ; 2006: 91 72       .r
    dey                                                               ; 2008: 88          .
    bpl loop_c2002                                                    ; 2009: 10 f7       ..
    ldy #0                                                            ; 200b: a0 00       ..
    jsr sub_c20c5                                                     ; 200d: 20 c5 20     .
    ldy #8                                                            ; 2010: a0 08       ..
    jsr sub_c20c5                                                     ; 2012: 20 c5 20     .
    ldy #$17                                                          ; 2015: a0 17       ..
    ldx #6                                                            ; 2017: a2 06       ..
    ; Exclusive-OR 6 bytes at (dst)+23 (every 8th byte) with $3c
loop_c2019:
    lda (dst),y                                                       ; 2019: b1 72       .r
    eor #$3c ; '<'                                                    ; 201b: 49 3c       I<
    sta (dst),y                                                       ; 201d: 91 72       .r
    ; add 8 to Y
    tya                                                               ; 201f: 98          .
    clc                                                               ; 2020: 18          .
    adc #8                                                            ; 2021: 69 08       i.
    tay                                                               ; 2023: a8          .
    dex                                                               ; 2024: ca          .
    bne loop_c2019                                                    ; 2025: d0 f2       ..
    ldx #$0f                                                          ; 2027: a2 0f       ..
    ; Invert 16 bytes at table
loop_c2029:
    lda table,x                                                       ; 2029: bd d2 20    ..
    eor #$ff                                                          ; 202c: 49 ff       I.
    sta table,x                                                       ; 202e: 9d d2 20    ..
    dex                                                               ; 2031: ca          .
    bpl loop_c2029                                                    ; 2032: 10 f5       ..
    ldx #3                                                            ; 2034: a2 03       ..
    ; OR 4 bytes from table onto zpblock
loop_c2036:
    lda zpblock,x                                                     ; 2036: b5 78       .x
    ora table,x                                                       ; 2038: 1d d2 20    ..
    sta zpblock,x                                                     ; 203b: 95 78       .x
    dex                                                               ; 203d: ca          .
    bpl loop_c2036                                                    ; 203e: 10 f6       ..
    ldy #7                                                            ; 2040: a0 07       ..
    ; Exclusive-OR 8 bytes from (src), masked with $0f, onto (dst)
loop_c2042:
    lda (src),y                                                       ; 2042: b1 70       .p
    and #$0f                                                          ; 2044: 29 0f       ).
    eor (dst),y                                                       ; 2046: 51 72       Qr
    sta (dst),y                                                       ; 2048: 91 72       .r
    dey                                                               ; 204a: 88          .
    bpl loop_c2042                                                    ; 204b: 10 f5       ..
    ldy #7                                                            ; 204d: a0 07       ..
    ; Mask 8 bytes at (dst) with (mask) and OR in (src)
loop_c204f:
    lda (dst),y                                                       ; 204f: b1 72       .r
    and (mask),y                                                      ; 2051: 31 74       1t
    ora (src),y                                                       ; 2053: 11 70       .p
    sta (dst),y                                                       ; 2055: 91 72       .r
    dey                                                               ; 2057: 88          .
    bpl loop_c204f                                                    ; 2058: 10 f5       ..
    ldy #0                                                            ; 205a: a0 00       ..
    ; Exclusive-OR N bytes from (src) onto (dst), N being count
loop_c205c:
    lda (src),y                                                       ; 205c: b1 70       .p
    eor (dst),y                                                       ; 205e: 51 72       Qr
    sta (dst),y                                                       ; 2060: 91 72       .r
    iny                                                               ; 2062: c8          .
    dec count                                                         ; 2063: c6 76       .v
    bne loop_c205c                                                    ; 2065: d0 f5       ..
    ldx #$47 ; 'G'                                                    ; 2067: a2 47       .G
    lda #0                                                            ; 2069: a9 00       ..
    ; Set A to the sum of 71 bytes from table (and the carries)
loop_c206b:
    adc return_1,x                                                    ; 206b: 7d d1 20    }.
    dex                                                               ; 206e: ca          .
    bne loop_c206b                                                    ; 206f: d0 fa       ..
    ldy #0                                                            ; 2071: a0 00       ..
    tya                                                               ; 2073: 98          .   ; A=0
    ; Set A to the exclusive-OR of 256 bytes from (src)
loop_c2074:
    eor (src),y                                                       ; 2074: 51 70       Qp
    iny                                                               ; 2076: c8          .
    bne loop_c2074                                                    ; 2077: d0 fb       ..
    ldx #3                                                            ; 2079: a2 03       ..
    ; Add 4 bytes from table to sum
loop_c207b:
    lda sum                                                           ; 207b: a5 77       .w
    clc                                                               ; 207d: 18          .
    adc table,x                                                       ; 207e: 7d d2 20    }.
    sta sum                                                           ; 2081: 85 77       .w
    dex                                                               ; 2083: ca          .
    bpl loop_c207b                                                    ; 2084: 10 f5       ..
    ldy #0                                                            ; 2086: a0 00       ..
    ldx #4                                                            ; 2088: a2 04       ..
    ; Exclusive-OR 1024 bytes at (dst) with $7f
c208a:
    lda (dst),y                                                       ; 208a: b1 72       .r
    eor #$7f                                                          ; 208c: 49 7f       I.
    sta (dst),y                                                       ; 208e: 91 72       .r
    dey                                                               ; 2090: 88          .
    bne c208a                                                         ; 2091: d0 f7       ..
    inc l0073                                                         ; 2093: e6 73       .s
    dex                                                               ; 2095: ca          .
    bne c208a                                                         ; 2096: d0 f2       ..
    ldy #0                                                            ; 2098: a0 00       ..
    ldx #4                                                            ; 209a: a2 04       ..
loop_c209c:
    lda (src),y                                                       ; 209c: b1 70       .p  ; Offset Y=0
    eor (dst),y                                                       ; 209e: 51 72       Qr
    sta (dst),y                                                       ; 20a0: 91 72       .r
    inc dst                                                           ; 20a2: e6 72       .r
    dex                                                               ; 20a4: ca          .
    bne loop_c209c                                                    ; 20a5: d0 f5       ..
    ldy #7                                                            ; 20a7: a0 07       ..
loop_c20a9:
    lda (src),y                                                       ; 20a9: b1 70       .p
    jsr return_2                                                      ; 20ab: 20 c4 20     .
    eor (dst),y                                                       ; 20ae: 51 72       Qr
    sta (dst),y                                                       ; 20b0: 91 72       .r
    dey                                                               ; 20b2: 88          .
    bpl loop_c20a9                                                    ; 20b3: 10 f4       ..
    ldy #7                                                            ; 20b5: a0 07       ..
loop_c20b7:
    lda (src),y                                                       ; 20b7: b1 70       .p
    eor (dst),y                                                       ; 20b9: 51 72       Qr
    sta (dst),y                                                       ; 20bb: 91 72       .r
    eor (mask),y                                                      ; 20bd: 51 74       Qt
    sta (dst),y                                                       ; 20bf: 91 72       .r
    dey                                                               ; 20c1: 88          .
    bpl loop_c20b7                                                    ; 20c2: 10 f3       ..
return_2:
    ; On Exit:
    ;     A and Y are preserved
    rts                                                               ; 20c4: 60          `

sub_c20c5:
    ; On Entry:
    ;     Y: 0 or 8
    ;     count, dst, dst+1, src and src+1 are inputs
    ldx count                                                         ; 20c5: a6 76       .v
    ; Exclusive-OR X+1 bytes from (src)+Y onto (dst)+Y
loop_c20c7:
    lda (dst),y                                                       ; 20c7: b1 72       .r
    eor (src),y                                                       ; 20c9: 51 70       Qp
    sta (dst),y                                                       ; 20cb: 91 72       .r
    iny                                                               ; 20cd: c8          .
    dex                                                               ; 20ce: ca          .
    bpl loop_c20c7                                                    ; 20cf: 10 f6       ..
return_1:
    rts                                                               ; 20d1: 60          `

; A table of 71 bytes, indexed by X (1 to 71), read at $206b
; A table of 16 bytes, indexed by X (0 to 15), read at $2029, $2038 and $207e, and written at $202e
table:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0  ; 20d2: 00 00 00... ...
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0  ; 20e6: 00 00 00... ...
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0  ; 20fa: 00 00 00... ...
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0                             ; 210e: 00 00 00... ...
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0                                   ; 2119: 00 00 00... ...
pydis_end:


; Automatically generated labels:
;     c208a
;     l0073
;     loop_c2002
;     loop_c2019
;     loop_c2029
;     loop_c2036
;     loop_c2042
;     loop_c204f
;     loop_c205c
;     loop_c206b
;     loop_c2074
;     loop_c207b
;     loop_c209c
;     loop_c20a9
;     loop_c20b7
;     loop_c20c7
;     return_1
;     return_2
;     sub_c20c5

; Stats:
;
;     Total size (Code + Data) = 290 bytes
;     Code                     = 210 bytes (72%)
;     Data                     = 80 bytes (28%)
;
;     Number of instructions   = 113
;     Number of data bytes     = 80 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

