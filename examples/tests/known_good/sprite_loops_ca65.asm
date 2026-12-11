; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
screen  = $0070
l0071   = $0071
src     = $0072
dst     = $0074

; User memory ($0e00-$7fff)
buffer  = $3000

; 6502 vectors ($fffa-$ffff)
lffff   = $ffff

    .org $2000

pydis_start:
start:
    jsr sub_c2023                                                     ; 2000: 20 23 20     #
    jsr sub_c2049                                                     ; 2003: 20 49 20     I
    jsr sub_c2079                                                     ; 2006: 20 79 20     y
    lda #$21 ; '!'                                                    ; 2009: a9 21       .!
    sta l2098                                                         ; 200b: 8d 98 20    ..
    lda #$21 ; '!'                                                    ; 200e: a9 21       .!
    sta l2099                                                         ; 2010: 8d 99 20    ..
    jsr sub_c2095                                                     ; 2013: 20 95 20     .
    jsr sub_c20a2                                                     ; 2016: 20 a2 20     .
    jsr sub_c20b2                                                     ; 2019: 20 b2 20     .
    jsr sub_c20c2                                                     ; 201c: 20 c2 20     .
    jsr sub_c20d0                                                     ; 201f: 20 d0 20     .
    rts                                                               ; 2022: 60          `

sub_c2023:
    ; On Entry:
    ;     l0071 and screen are inputs
    ; Exclusive-OR 24 bytes from l20df onto (screen), a row at a time down the screen (640 bytes a character row)
    ldx #0                                                            ; 2023: a2 00       ..
c2025:
    ldy #0                                                            ; 2025: a0 00       ..
    lda l20df,x                                                       ; 2027: bd df 20    ..
    eor (screen),y                                                    ; 202a: 51 70       Qp
    sta (screen),y                                                    ; 202c: 91 70       .p
    inc screen                                                        ; 202e: e6 70       .p
    lda screen                                                        ; 2030: a5 70       .p
    and #7                                                            ; 2032: 29 07       ).
    bne c2043                                                         ; 2034: d0 0d       ..
    ; Add $0278 to screen (16 bits)
    lda screen                                                        ; 2036: a5 70       .p
    clc                                                               ; 2038: 18          .
    adc #$78 ; 'x'                                                    ; 2039: 69 78       ix
    sta screen                                                        ; 203b: 85 70       .p
    lda l0071                                                         ; 203d: a5 71       .q
    adc #2                                                            ; 203f: 69 02       i.
    sta l0071                                                         ; 2041: 85 71       .q
c2043:
    inx                                                               ; 2043: e8          .
    cpx #$18                                                          ; 2044: e0 18       ..
    bne c2025                                                         ; 2046: d0 dd       ..
    rts                                                               ; 2048: 60          `

sub_c2049:
    ; On Entry:
    ;     l0071 and screen are inputs
    ; Exclusive-OR 32 bytes from l20f7 onto (screen), 2 bytes across by 16 rows down the screen (640 bytes a character row)
    ldx #0                                                            ; 2049: a2 00       ..
c204b:
    ldy #0                                                            ; 204b: a0 00       ..
    lda l20f7,x                                                       ; 204d: bd f7 20    ..
    eor (screen),y                                                    ; 2050: 51 70       Qp
    sta (screen),y                                                    ; 2052: 91 70       .p
    inx                                                               ; 2054: e8          .
    ldy #8                                                            ; 2055: a0 08       ..
    lda l20f7,x                                                       ; 2057: bd f7 20    ..
    eor (screen),y                                                    ; 205a: 51 70       Qp
    sta (screen),y                                                    ; 205c: 91 70       .p
    inx                                                               ; 205e: e8          .
    inc screen                                                        ; 205f: e6 70       .p
    lda screen                                                        ; 2061: a5 70       .p
    and #7                                                            ; 2063: 29 07       ).
    bne c2074                                                         ; 2065: d0 0d       ..
    ; Add $0278 to screen (16 bits)
    lda screen                                                        ; 2067: a5 70       .p
    clc                                                               ; 2069: 18          .
    adc #$78 ; 'x'                                                    ; 206a: 69 78       ix
    sta screen                                                        ; 206c: 85 70       .p
    lda l0071                                                         ; 206e: a5 71       .q
    adc #2                                                            ; 2070: 69 02       i.
    sta l0071                                                         ; 2072: 85 71       .q
c2074:
    cpx #$20 ; ' '                                                    ; 2074: e0 20       .
    bne c204b                                                         ; 2076: d0 d3       ..
    rts                                                               ; 2078: 60          `

sub_c2079:
    ; On Entry:
    ;     l0071 and screen are inputs
    ; OR 10 bytes from l2117 onto (screen) (every 8th byte)
    ldx #0                                                            ; 2079: a2 00       ..
loop_c207b:
    ldy #0                                                            ; 207b: a0 00       ..
    lda l2117,x                                                       ; 207d: bd 17 21    ..!
    ora (screen),y                                                    ; 2080: 11 70       .p
    sta (screen),y                                                    ; 2082: 91 70       .p
    ; Add 8 to screen (16 bits)
    lda screen                                                        ; 2084: a5 70       .p
    clc                                                               ; 2086: 18          .
    adc #8                                                            ; 2087: 69 08       i.
    sta screen                                                        ; 2089: 85 70       .p
    bcc c208f                                                         ; 208b: 90 02       ..
    inc l0071                                                         ; 208d: e6 71       .q
c208f:
    inx                                                               ; 208f: e8          .
    cpx #$0a                                                          ; 2090: e0 0a       ..
    bne loop_c207b                                                    ; 2092: d0 e7       ..
    rts                                                               ; 2094: 60          `

sub_c2095:
    ; On Entry:
    ;     dst and dst+1 are inputs
    ; Exclusive-OR 16 bytes from (l2098) onto (dst)
    ldy #$0f                                                          ; 2095: a0 0f       ..
loop_c2097:
l2098 = loop_c2097+1
l2099 = loop_c2097+2
    lda lffff,y                                                       ; 2097: b9 ff ff    ...
    eor (dst),y                                                       ; 209a: 51 74       Qt
    sta (dst),y                                                       ; 209c: 91 74       .t
    dey                                                               ; 209e: 88          .
    bpl loop_c2097                                                    ; 209f: 10 f6       ..
    rts                                                               ; 20a1: 60          `

sub_c20a2:
    ; On Entry:
    ;     dst, dst+1, src and src+1 are inputs
    ; Exclusive-OR 8 bytes from (src), shifted right 4 bits, onto (dst)
    ldy #7                                                            ; 20a2: a0 07       ..
loop_c20a4:
    lda (src),y                                                       ; 20a4: b1 72       .r
    lsr                                                               ; 20a6: 4a          J
    lsr                                                               ; 20a7: 4a          J
    lsr                                                               ; 20a8: 4a          J
    lsr                                                               ; 20a9: 4a          J
    eor (dst),y                                                       ; 20aa: 51 74       Qt
    sta (dst),y                                                       ; 20ac: 91 74       .t
    dey                                                               ; 20ae: 88          .
    bpl loop_c20a4                                                    ; 20af: 10 f3       ..
    rts                                                               ; 20b1: 60          `

sub_c20b2:
    ; On Entry:
    ;     dst and dst+1 are inputs
    ; Exclusive-OR 8 bytes from l2131 (last byte first) onto (dst)
    ldx #0                                                            ; 20b2: a2 00       ..
    ldy #7                                                            ; 20b4: a0 07       ..
loop_c20b6:
    lda l2131,x                                                       ; 20b6: bd 31 21    .1!
    eor (dst),y                                                       ; 20b9: 51 74       Qt
    sta (dst),y                                                       ; 20bb: 91 74       .t
    inx                                                               ; 20bd: e8          .
    dey                                                               ; 20be: 88          .
    bpl loop_c20b6                                                    ; 20bf: 10 f5       ..
    rts                                                               ; 20c1: 60          `

sub_c20c2:
    ; On Entry:
    ;     dst, dst+1, src and src+1 are inputs
    ; Exclusive-OR 8 bytes from (src) onto (dst)
    ldy #7                                                            ; 20c2: a0 07       ..
loop_c20c4:
    lda (src),y                                                       ; 20c4: b1 72       .r
    beq c20cc                                                         ; 20c6: f0 04       ..
    eor (dst),y                                                       ; 20c8: 51 74       Qt
    sta (dst),y                                                       ; 20ca: 91 74       .t
c20cc:
    dey                                                               ; 20cc: 88          .
    bpl loop_c20c4                                                    ; 20cd: 10 f5       ..
    rts                                                               ; 20cf: 60          `

sub_c20d0:
    ; Exclusive-OR 16 bytes from l2139 with l2121 into buffer
    ldx #$0f                                                          ; 20d0: a2 0f       ..
loop_c20d2:
    lda l2139,x                                                       ; 20d2: bd 39 21    .9!
    eor l2121,x                                                       ; 20d5: 5d 21 21    ]!!
    sta buffer,x                                                      ; 20d8: 9d 00 30    ..0
    dex                                                               ; 20db: ca          .
    bpl loop_c20d2                                                    ; 20dc: 10 f4       ..
    rts                                                               ; 20de: 60          `

; A table of 24 bytes, indexed by X (0 to 23), read at $2027
l20df:
    .byte $11, $11, $11, $11, $11, $11, $11, $11, $11, $11, $11, $11  ; 20df: 11 11 11... ...
    .byte $11, $11, $11, $11, $11, $11, $11, $11, $11, $11, $11, $11  ; 20eb: 11 11 11... ...
; A table of 32 bytes, indexed by X (0 to 31), read at $204d and $2057
l20f7:
    .byte $22, $22, $22, $22, $22, $22, $22, $22, $22, $22, $22, $22  ; 20f7: 22 22 22... """
    .byte $22, $22, $22, $22, $22, $22, $22, $22, $22, $22, $22, $22  ; 2103: 22 22 22... """
    .byte $22, $22, $22, $22, $22, $22, $22, $22                      ; 210f: 22 22 22... """
; A table of 10 bytes, indexed by X (0 to 9), read at $207d
l2117:
    .byte $33, $33, $33, $33, $33, $33, $33, $33, $33, $33            ; 2117: 33 33 33... 333
; A table of 16 bytes, indexed by X (0 to 15), read at $20d5
l2121:
    .byte "DDDDDDDDDDDDDDDD"                                          ; 2121: 44 44 44... DDD
l2131:
    .byte "ffffffff"                                                  ; 2131: 66 66 66... fff
; A table of 16 bytes, indexed by X (0 to 15), read at $20d2
l2139:
    .byte $88, $88, $88, $88, $88, $88, $88, $88, $88, $88, $88, $88  ; 2139: 88 88 88... ...
    .byte $88, $88, $88, $88                                          ; 2145: 88 88 88... ...
pydis_end:


; Automatically generated labels:
;     c2025
;     c2043
;     c204b
;     c2074
;     c208f
;     c20cc
;     l0071
;     l2098
;     l2099
;     l20df
;     l20f7
;     l2117
;     l2121
;     l2131
;     l2139
;     lffff
;     loop_c207b
;     loop_c2097
;     loop_c20a4
;     loop_c20b6
;     loop_c20c4
;     loop_c20d2
;     sub_c2023
;     sub_c2049
;     sub_c2079
;     sub_c2095
;     sub_c20a2
;     sub_c20b2
;     sub_c20c2
;     sub_c20d0

; Stats:
;
;     Total size (Code + Data) = 329 bytes
;     Code                     = 223 bytes (68%)
;     Data                     = 106 bytes (32%)
;
;     Number of instructions   = 115
;     Number of data bytes     = 82 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 24 bytes
;     Number of strings        = 2

