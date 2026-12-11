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
    ; Exclusive-OR 8 bytes from (src) onto (dst)
    ldy #7                                                            ; 2000: a0 07       ..
loop_c2002:
    lda (src),y                                                       ; 2002: b1 70       .p
    eor (dst),y                                                       ; 2004: 51 72       Qr
    sta (dst),y                                                       ; 2006: 91 72       .r
    dey                                                               ; 2008: 88          .
    bpl loop_c2002                                                    ; 2009: 10 f7       ..
    ldy #0                                                            ; 200b: a0 00       ..
    jsr sub_c20d7                                                     ; 200d: 20 d7 20     .
    ldy #8                                                            ; 2010: a0 08       ..
    jsr sub_c20d7                                                     ; 2012: 20 d7 20     .
    ; Exclusive-OR 6 bytes at (dst)+23 (every 8th byte) with $3c
    ldy #$17                                                          ; 2015: a0 17       ..
    ldx #6                                                            ; 2017: a2 06       ..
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
    ; Invert 16 bytes at table
    ldx #$0f                                                          ; 2027: a2 0f       ..
loop_c2029:
    lda table,x                                                       ; 2029: bd e4 20    ..
    eor #$ff                                                          ; 202c: 49 ff       I.
    sta table,x                                                       ; 202e: 9d e4 20    ..
    dex                                                               ; 2031: ca          .
    bpl loop_c2029                                                    ; 2032: 10 f5       ..
    ; OR 4 bytes from table onto zpblock
    ldx #3                                                            ; 2034: a2 03       ..
loop_c2036:
    lda zpblock,x                                                     ; 2036: b5 78       .x
    ora table,x                                                       ; 2038: 1d e4 20    ..
    sta zpblock,x                                                     ; 203b: 95 78       .x
    dex                                                               ; 203d: ca          .
    bpl loop_c2036                                                    ; 203e: 10 f6       ..
    ; Exclusive-OR 8 bytes from (src), masked with $0f, onto (dst)
    ldy #7                                                            ; 2040: a0 07       ..
loop_c2042:
    lda (src),y                                                       ; 2042: b1 70       .p
    and #$0f                                                          ; 2044: 29 0f       ).
    eor (dst),y                                                       ; 2046: 51 72       Qr
    sta (dst),y                                                       ; 2048: 91 72       .r
    dey                                                               ; 204a: 88          .
    bpl loop_c2042                                                    ; 204b: 10 f5       ..
    ; Mask 8 bytes at (dst) with (mask) and OR in (src)
    ldy #7                                                            ; 204d: a0 07       ..
loop_c204f:
    lda (dst),y                                                       ; 204f: b1 72       .r
    and (mask),y                                                      ; 2051: 31 74       1t
    ora (src),y                                                       ; 2053: 11 70       .p
    sta (dst),y                                                       ; 2055: 91 72       .r
    dey                                                               ; 2057: 88          .
    bpl loop_c204f                                                    ; 2058: 10 f5       ..
    ; Exclusive-OR N bytes from (src) onto (dst), N being count
    ldy #0                                                            ; 205a: a0 00       ..
loop_c205c:
    lda (src),y                                                       ; 205c: b1 70       .p
    eor (dst),y                                                       ; 205e: 51 72       Qr
    sta (dst),y                                                       ; 2060: 91 72       .r
    iny                                                               ; 2062: c8          .
    dec count                                                         ; 2063: c6 76       .v
    bne loop_c205c                                                    ; 2065: d0 f5       ..
    ; Set A to the sum of 71 bytes from table (and the carries)
    ldx #$47 ; 'G'                                                    ; 2067: a2 47       .G
    lda #0                                                            ; 2069: a9 00       ..
loop_c206b:
    adc table - 1,x                                                   ; 206b: 7d e3 20    }.
    dex                                                               ; 206e: ca          .
    bne loop_c206b                                                    ; 206f: d0 fa       ..
    ldy #0                                                            ; 2071: a0 00       ..
    tya                                                               ; 2073: 98          .   ; A=0
    ; Set A to the exclusive-OR of 256 bytes from (src)
loop_c2074:
    eor (src),y                                                       ; 2074: 51 70       Qp
    iny                                                               ; 2076: c8          .
    bne loop_c2074                                                    ; 2077: d0 fb       ..
    ; Add 4 bytes from table to sum
    ldx #3                                                            ; 2079: a2 03       ..
loop_c207b:
    lda sum                                                           ; 207b: a5 77       .w
    clc                                                               ; 207d: 18          .
    adc table,x                                                       ; 207e: 7d e4 20    }.
    sta sum                                                           ; 2081: 85 77       .w
    dex                                                               ; 2083: ca          .
    bpl loop_c207b                                                    ; 2084: 10 f5       ..
    ; Exclusive-OR 1024 bytes at (dst) with $7f
    ldy #0                                                            ; 2086: a0 00       ..
    ldx #4                                                            ; 2088: a2 04       ..
c208a:
    lda (dst),y                                                       ; 208a: b1 72       .r
    eor #$7f                                                          ; 208c: 49 7f       I.
    sta (dst),y                                                       ; 208e: 91 72       .r
    dey                                                               ; 2090: 88          .
    bne c208a                                                         ; 2091: d0 f7       ..
    inc l0073                                                         ; 2093: e6 73       .s
    dex                                                               ; 2095: ca          .
    bne c208a                                                         ; 2096: d0 f2       ..
    jsr return_1                                                      ; 2098: 20 d6 20     .
    ; Exclusive-OR 4 bytes from (src)+count onto (dst)+count
    ldx #4                                                            ; 209b: a2 04       ..
loop_c209d:
    ldy count                                                         ; 209d: a4 76       .v
    lda (src),y                                                       ; 209f: b1 70       .p
    eor (dst),y                                                       ; 20a1: 51 72       Qr
    sta (dst),y                                                       ; 20a3: 91 72       .r
    inc count                                                         ; 20a5: e6 76       .v
    dex                                                               ; 20a7: ca          .
    bne loop_c209d                                                    ; 20a8: d0 f3       ..
    ldy #0                                                            ; 20aa: a0 00       ..
    ldx #4                                                            ; 20ac: a2 04       ..
loop_c20ae:
    lda (src),y                                                       ; 20ae: b1 70       .p  ; Offset Y=0
    eor (dst),y                                                       ; 20b0: 51 72       Qr
    sta (dst),y                                                       ; 20b2: 91 72       .r
    inc dst                                                           ; 20b4: e6 72       .r
    dex                                                               ; 20b6: ca          .
    bne loop_c20ae                                                    ; 20b7: d0 f5       ..
    ldy #7                                                            ; 20b9: a0 07       ..
loop_c20bb:
    lda (src),y                                                       ; 20bb: b1 70       .p
    jsr return_1                                                      ; 20bd: 20 d6 20     .
    eor (dst),y                                                       ; 20c0: 51 72       Qr
    sta (dst),y                                                       ; 20c2: 91 72       .r
    dey                                                               ; 20c4: 88          .
    bpl loop_c20bb                                                    ; 20c5: 10 f4       ..
    ldy #7                                                            ; 20c7: a0 07       ..
loop_c20c9:
    lda (src),y                                                       ; 20c9: b1 70       .p
    eor (dst),y                                                       ; 20cb: 51 72       Qr
    sta (dst),y                                                       ; 20cd: 91 72       .r
    eor (mask),y                                                      ; 20cf: 51 74       Qt
    sta (dst),y                                                       ; 20d1: 91 72       .r
    dey                                                               ; 20d3: 88          .
    bpl loop_c20c9                                                    ; 20d4: 10 f3       ..
return_1:
    ; On Exit:
    ;     A and Y are preserved
    rts                                                               ; 20d6: 60          `

sub_c20d7:
    ; On Entry:
    ;     Y: 0 or 8
    ;     count, dst, dst+1, src and src+1 are inputs
    ldx count                                                         ; 20d7: a6 76       .v
    ; Exclusive-OR X+1 bytes from (src)+Y onto (dst)+Y
loop_c20d9:
    lda (dst),y                                                       ; 20d9: b1 72       .r
    eor (src),y                                                       ; 20db: 51 70       Qp
    sta (dst),y                                                       ; 20dd: 91 72       .r
    iny                                                               ; 20df: c8          .
    dex                                                               ; 20e0: ca          .
    bpl loop_c20d9                                                    ; 20e1: 10 f6       ..
    rts                                                               ; 20e3: 60          `

; A table of 71 bytes, indexed by X (1 to 71), read at $206b
; A table of 16 bytes, indexed by X (0 to 15), read at $2029, $2038 and $207e, and written at $202e
table:
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0  ; 20e4: 00 00 00... ...
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0  ; 20f8: 00 00 00... ...
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0  ; 210c: 00 00 00... ...
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0                             ; 2120: 00 00 00... ...
    .byte 0, 0, 0, 0, 0, 0, 0, 0, 0                                   ; 212b: 00 00 00... ...
pydis_end:

.assert (table - 1) = $20e3, error, "Assertion failed: table - 1 = $20e3"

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
;     loop_c209d
;     loop_c20ae
;     loop_c20bb
;     loop_c20c9
;     loop_c20d9
;     return_1
;     sub_c20d7

; Stats:
;
;     Total size (Code + Data) = 308 bytes
;     Code                     = 228 bytes (74%)
;     Data                     = 80 bytes (26%)
;
;     Number of instructions   = 122
;     Number of data bytes     = 80 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

