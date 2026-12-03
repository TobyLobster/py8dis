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
l0071   = $0071
dst     = $0072
l0073   = $0073
count   = $0074
vol_lo  = $0075
vol_hi  = $0076

; Other
lffee   = $ffee

    .org $2000

pydis_start:
start:
    .word sub_c202c, sub_c2036, sub_c2044, sub_c204b, sub_c2055       ; 2000: 2c 20 36... , 6
    .word sub_c2061, sub_c206b, sub_c2071, sub_c2077, sub_c207d       ; 200a: 61 20 6b... a k
    .word sub_c2083, sub_c208d, sub_c209b, sub_c20ac, sub_c20bc       ; 2014: 83 20 8d... . .
    .word sub_c20cc,     c20dd, sub_c20ec, sub_c20f6, sub_c20fd       ; 201e: cc 20 dd... . .
    .word sub_c2109, sub_c2111                                        ; 2028: 09 21 11... .!.

sub_c202c:
    ; Convert A (0 to 15) to a hex digit ('0' to '9', 'A' to 'F')
    cld                                                               ; 202c: d8          .
    cmp #$0a                                                          ; 202d: c9 0a       ..
    bcc c2033                                                         ; 202f: 90 02       ..
    adc #6                                                            ; 2031: 69 06       i.  ; Carry is set, so adding 7
c2033:
    adc #$30 ; '0'                                                    ; 2033: 69 30       i0
    rts                                                               ; 2035: 60          `

sub_c2036:
    ; Convert the low 4 bits of A to a hex digit ('0' to '9', 'A' to 'F')
    cld                                                               ; 2036: d8          .
    and #$0f                                                          ; 2037: 29 0f       ).
    cmp #$0a                                                          ; 2039: c9 0a       ..
    bcc c203f                                                         ; 203b: 90 02       ..
    adc #6                                                            ; 203d: 69 06       i.  ; Carry is set, so adding 7
c203f:
    adc #$30 ; '0'                                                    ; 203f: 69 30       i0
    jmp lffee                                                         ; 2041: 4c ee ff    L..

sub_c2044:
    ; Convert A (0 to 15) to a hex digit ('0' to '9', 'A' to 'F'), using decimal mode
    sed                                                               ; 2044: f8          .
    cmp #$0a                                                          ; 2045: c9 0a       ..
    adc #$30 ; '0'                                                    ; 2047: 69 30       i0
    cld                                                               ; 2049: d8          .
    rts                                                               ; 204a: 60          `

sub_c204b:
    ; Convert A (0 to 15) to a hex digit ('0' to '9', 'a' to 'f')
    cld                                                               ; 204b: d8          .
    cmp #$0a                                                          ; 204c: c9 0a       ..
    bcc c2052                                                         ; 204e: 90 02       ..
    adc #$26 ; '&'                                                    ; 2050: 69 26       i&  ; Carry is set, so adding 39
c2052:
    adc #$30 ; '0'                                                    ; 2052: 69 30       i0
    rts                                                               ; 2054: 60          `

sub_c2055:
    ; Convert the low 4 bits of A to a hex digit ('0' to '9', 'A' to 'F', with bit 7
    ; set)
    cld                                                               ; 2055: d8          .
    and #$0f                                                          ; 2056: 29 0f       ).
    ora #$b0                                                          ; 2058: 09 b0       ..
    cmp #$ba                                                          ; 205a: c9 ba       ..
    bcc return_1                                                      ; 205c: 90 02       ..
    adc #6                                                            ; 205e: 69 06       i.  ; Carry is set, so adding 7
return_1:
    rts                                                               ; 2060: 60          `

sub_c2061:
    cld                                                               ; 2061: d8          .
    cmp #$0a                                                          ; 2062: c9 0a       ..
    bcc c2068                                                         ; 2064: 90 02       ..
    adc #5                                                            ; 2066: 69 05       i.  ; Carry is set, so adding 6
c2068:
    adc #$30 ; '0'                                                    ; 2068: 69 30       i0
    rts                                                               ; 206a: 60          `

sub_c206b:
    ; Negate A
    eor #$ff                                                          ; 206b: 49 ff       I.
    clc                                                               ; 206d: 18          .
    adc #1                                                            ; 206e: 69 01       i.
    rts                                                               ; 2070: 60          `

sub_c2071:
    ; Set A to 9 - A
    eor #$ff                                                          ; 2071: 49 ff       I.
    sec                                                               ; 2073: 38          8
    adc #9                                                            ; 2074: 69 09       i.  ; Carry is set, so adding 10
    rts                                                               ; 2076: 60          `

sub_c2077:
    ; Set A to count - A
    eor #$ff                                                          ; 2077: 49 ff       I.
    sec                                                               ; 2079: 38          8
    adc count                                                         ; 207a: 65 74       et  ; +1 because carry is set
    rts                                                               ; 207c: 60          `

sub_c207d:
    clc                                                               ; 207d: 18          .
    ; Negate A
    eor #$ff                                                          ; 207e: 49 ff       I.
    adc #1                                                            ; 2080: 69 01       i.
    rts                                                               ; 2082: 60          `

sub_c2083:
    ; Set A to its absolute value, less 1 if it's negative
    cmp #0                                                            ; 2083: c9 00       ..
    bpl c2089                                                         ; 2085: 10 02       ..
    eor #$ff                                                          ; 2087: 49 ff       I.
c2089:
    clc                                                               ; 2089: 18          .
    adc #1                                                            ; 208a: 69 01       i.
    rts                                                               ; 208c: 60          `

sub_c208d:
    ; Set vol to -A (16 bits)
    eor #$ff                                                          ; 208d: 49 ff       I.
    clc                                                               ; 208f: 18          .
    adc #1                                                            ; 2090: 69 01       i.
    sta vol_lo                                                        ; 2092: 85 75       .u
    lda #$ff                                                          ; 2094: a9 ff       ..
    adc #0                                                            ; 2096: 69 00       i.
    sta vol_hi                                                        ; 2098: 85 76       .v
    rts                                                               ; 209a: 60          `

sub_c209b:
    ldy #0                                                            ; 209b: a0 00       ..
    ; Copy X pages of memory from the address in src to the address in dst
c209d:
    lda (src),y                                                       ; 209d: b1 70       .p
    sta (dst),y                                                       ; 209f: 91 72       .r
    iny                                                               ; 20a1: c8          .
    bne c209d                                                         ; 20a2: d0 f9       ..
    inc l0071                                                         ; 20a4: e6 71       .q
    inc l0073                                                         ; 20a6: e6 73       .s
    dex                                                               ; 20a8: ca          .
    bne c209d                                                         ; 20a9: d0 f2       ..
    rts                                                               ; 20ab: 60          `

sub_c20ac:
    ldx #4                                                            ; 20ac: a2 04       ..
    ldy #0                                                            ; 20ae: a0 00       ..
    tya                                                               ; 20b0: 98          .   ; A=0
    ; Clear 4 pages of memory at the address in dst
c20b1:
    sta (dst),y                                                       ; 20b1: 91 72       .r  ; A=0
    iny                                                               ; 20b3: c8          .
    bne c20b1                                                         ; 20b4: d0 fb       ..
    inc l0073                                                         ; 20b6: e6 73       .s
    dex                                                               ; 20b8: ca          .
    bne c20b1                                                         ; 20b9: d0 f6       ..
    rts                                                               ; 20bb: 60          `

sub_c20bc:
    ldy #0                                                            ; 20bc: a0 00       ..
    ; Set N pages of memory at the address in dst to $20, N being count (0 for 256)
c20be:
    lda #$20 ; ' '                                                    ; 20be: a9 20       .
    sta (dst),y                                                       ; 20c0: 91 72       .r
    iny                                                               ; 20c2: c8          .
    bne c20be                                                         ; 20c3: d0 f9       ..
    inc l0073                                                         ; 20c5: e6 73       .s
    dec count                                                         ; 20c7: c6 74       .t
    bne c20be                                                         ; 20c9: d0 f3       ..
    rts                                                               ; 20cb: 60          `

sub_c20cc:
    ldy #0                                                            ; 20cc: a0 00       ..
    ; Copy X pages of memory from the address in src to the address in dst
loop_c20ce:
    lda (src),y                                                       ; 20ce: b1 70       .p
    sta (dst),y                                                       ; 20d0: 91 72       .r
    iny                                                               ; 20d2: c8          .
    bne c20da                                                         ; 20d3: d0 05       ..
    inc l0071                                                         ; 20d5: e6 71       .q
    inc l0073                                                         ; 20d7: e6 73       .s
    dex                                                               ; 20d9: ca          .
c20da:
    bne loop_c20ce                                                    ; 20da: d0 f2       ..
    rts                                                               ; 20dc: 60          `

c20dd:
    lda (src),y                                                       ; 20dd: b1 70       .p
    sta (dst),y                                                       ; 20df: 91 72       .r
    iny                                                               ; 20e1: c8          .
    bne c20dd                                                         ; 20e2: d0 f9       ..
    inc l0071                                                         ; 20e4: e6 71       .q
    inc l0073                                                         ; 20e6: e6 73       .s
    dex                                                               ; 20e8: ca          .
    bne c20dd                                                         ; 20e9: d0 f2       ..
    rts                                                               ; 20eb: 60          `

sub_c20ec:
    ; Set A to the absolute value of count
    lda count                                                         ; 20ec: a5 74       .t
    bpl return_2                                                      ; 20ee: 10 05       ..
    eor #$ff                                                          ; 20f0: 49 ff       I.
    clc                                                               ; 20f2: 18          .
    adc #1                                                            ; 20f3: 69 01       i.
return_2:
    rts                                                               ; 20f5: 60          `

sub_c20f6:
    ; Set A to its absolute value, less 1 if it's negative
    cmp #0                                                            ; 20f6: c9 00       ..
    bpl return_3                                                      ; 20f8: 10 02       ..
    eor #$ff                                                          ; 20fa: 49 ff       I.
return_3:
    rts                                                               ; 20fc: 60          `

sub_c20fd:
    ; Set A to the difference between src and count
    lda src                                                           ; 20fd: a5 70       .p
    sec                                                               ; 20ff: 38          8
    sbc count                                                         ; 2100: e5 74       .t
    bcs return_4                                                      ; 2102: b0 04       ..
    eor #$ff                                                          ; 2104: 49 ff       I.
    adc #1                                                            ; 2106: 69 01       i.
return_4:
    rts                                                               ; 2108: 60          `

sub_c2109:
    ; Set A to the difference between A and $0a, less 1 if the first is smaller
    sec                                                               ; 2109: 38          8
    sbc #$0a                                                          ; 210a: e9 0a       ..
    bcs return_5                                                      ; 210c: b0 02       ..
    eor #$ff                                                          ; 210e: 49 ff       I.
return_5:
    rts                                                               ; 2110: 60          `

sub_c2111:
    sec                                                               ; 2111: 38          8
    sbc count                                                         ; 2112: e5 74       .t
    bcs return_6                                                      ; 2114: b0 04       ..
    eor #$ff                                                          ; 2116: 49 ff       I.
    ldy #0                                                            ; 2118: a0 00       ..
return_6:
    rts                                                               ; 211a: 60          `

pydis_end:

.assert (c20dd) = $20dd, error, "Assertion failed: c20dd = $20dd"
.assert (sub_c202c) = $202c, error, "Assertion failed: sub_c202c = $202c"
.assert (sub_c2036) = $2036, error, "Assertion failed: sub_c2036 = $2036"
.assert (sub_c2044) = $2044, error, "Assertion failed: sub_c2044 = $2044"
.assert (sub_c204b) = $204b, error, "Assertion failed: sub_c204b = $204b"
.assert (sub_c2055) = $2055, error, "Assertion failed: sub_c2055 = $2055"
.assert (sub_c2061) = $2061, error, "Assertion failed: sub_c2061 = $2061"
.assert (sub_c206b) = $206b, error, "Assertion failed: sub_c206b = $206b"
.assert (sub_c2071) = $2071, error, "Assertion failed: sub_c2071 = $2071"
.assert (sub_c2077) = $2077, error, "Assertion failed: sub_c2077 = $2077"
.assert (sub_c207d) = $207d, error, "Assertion failed: sub_c207d = $207d"
.assert (sub_c2083) = $2083, error, "Assertion failed: sub_c2083 = $2083"
.assert (sub_c208d) = $208d, error, "Assertion failed: sub_c208d = $208d"
.assert (sub_c209b) = $209b, error, "Assertion failed: sub_c209b = $209b"
.assert (sub_c20ac) = $20ac, error, "Assertion failed: sub_c20ac = $20ac"
.assert (sub_c20bc) = $20bc, error, "Assertion failed: sub_c20bc = $20bc"
.assert (sub_c20cc) = $20cc, error, "Assertion failed: sub_c20cc = $20cc"
.assert (sub_c20ec) = $20ec, error, "Assertion failed: sub_c20ec = $20ec"
.assert (sub_c20f6) = $20f6, error, "Assertion failed: sub_c20f6 = $20f6"
.assert (sub_c20fd) = $20fd, error, "Assertion failed: sub_c20fd = $20fd"
.assert (sub_c2109) = $2109, error, "Assertion failed: sub_c2109 = $2109"
.assert (sub_c2111) = $2111, error, "Assertion failed: sub_c2111 = $2111"

; Automatically generated labels:
;     c2033
;     c203f
;     c2052
;     c2068
;     c2089
;     c209d
;     c20b1
;     c20be
;     c20da
;     c20dd
;     l0071
;     l0073
;     lffee
;     loop_c20ce
;     return_1
;     return_2
;     return_3
;     return_4
;     return_5
;     return_6
;     sub_c202c
;     sub_c2036
;     sub_c2044
;     sub_c204b
;     sub_c2055
;     sub_c2061
;     sub_c206b
;     sub_c2071
;     sub_c2077
;     sub_c207d
;     sub_c2083
;     sub_c208d
;     sub_c209b
;     sub_c20ac
;     sub_c20bc
;     sub_c20cc
;     sub_c20ec
;     sub_c20f6
;     sub_c20fd
;     sub_c2109
;     sub_c2111

; Stats:
;
;     Total size (Code + Data) = 283 bytes
;     Code                     = 239 bytes (84%)
;     Data                     = 44 bytes (16%)
;
;     Number of instructions   = 143
;     Number of data bytes     = 0 bytes
;     Number of data words     = 44 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

