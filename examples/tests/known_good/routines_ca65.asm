; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
l0000       = $0000
l0001       = $0001
num1        = $0070
num2        = $0071
product_lo  = $0072
product_hi  = $0073
a_lo        = $0074
a_hi        = $0075
b_lo        = $0076
b_hi        = $0077
result      = $0078
l0079       = $0079
l007a       = $007a
l007b       = $007b
dividend    = $007c
l007d       = $007d
divisor     = $007e
n_lo        = $0080
n_hi        = $0081
root        = $0082
rem         = $0083
bin         = $0084
bcd         = $0085
l0086       = $0086
temp        = $0087
src         = $0088
dst         = $008a

; Other
oswrch  = $ffee

    .org $2000

pydis_start:
start:
    jsr c202e                                                         ; 2000: 20 2e 20     .
    jsr sub_c2044                                                     ; 2003: 20 44 20     D
    jsr sub_c206b                                                     ; 2006: 20 6b 20     k
    jsr sub_c2082                                                     ; 2009: 20 82 20     .
    jsr sub_c20ac                                                     ; 200c: 20 ac 20     .
    jsr sub_c20c8                                                     ; 200f: 20 c8 20     .
    jsr sub_c20db                                                     ; 2012: 20 db 20     .
    jsr sub_c20eb                                                     ; 2015: 20 eb 20     .
    jsr sub_c20f2                                                     ; 2018: 20 f2 20     .
    jsr sub_c2101                                                     ; 201b: 20 01 21     .!
    jsr c210a                                                         ; 201e: 20 0a 21     .!
    jsr sub_c2113                                                     ; 2021: 20 13 21     .!
    jsr sub_c2121                                                     ; 2024: 20 21 21     !!
    jsr sub_c212c                                                     ; 2027: 20 2c 21     ,!
    jsr sub_c2139                                                     ; 202a: 20 39 21     9!
    rts                                                               ; 202d: 60          `

c202e:
    ; On Entry:
    ;     num1, num2 and product_lo are inputs
    ; Set product (16 bits) to num1 * num2
    lda #0                                                            ; 202e: a9 00       ..
    sta product_hi                                                    ; 2030: 85 73       .s
    ldx #8                                                            ; 2032: a2 08       ..
loop_c2034:
    lsr num1                                                          ; 2034: 46 70       Fp
    bcc c203b                                                         ; 2036: 90 03       ..
    clc                                                               ; 2038: 18          .
    adc num2                                                          ; 2039: 65 71       eq
c203b:
    ror                                                               ; 203b: 6a          j
    ror product_lo                                                    ; 203c: 66 72       fr
    dex                                                               ; 203e: ca          .
    bne loop_c2034                                                    ; 203f: d0 f3       ..
    sta product_hi                                                    ; 2041: 85 73       .s
    rts                                                               ; 2043: 60          `

sub_c2044:
    ; On Entry:
    ;     a, b, l0079 and result are inputs
    ; Set result (32 bits) to a (16 bits) * b (16 bits)
    lda #0                                                            ; 2044: a9 00       ..
    sta l007a                                                         ; 2046: 85 7a       .z
    sta l007b                                                         ; 2048: 85 7b       .{
    ldx #$10                                                          ; 204a: a2 10       ..
loop_c204c:
    lsr b_hi                                                          ; 204c: 46 77       Fw
    ror b_lo                                                          ; 204e: 66 76       fv
    bcc c205f                                                         ; 2050: 90 0d       ..
    ; Add a to l007a (16 bits)
    lda l007a                                                         ; 2052: a5 7a       .z
    clc                                                               ; 2054: 18          .
    adc a_lo                                                          ; 2055: 65 74       et
    sta l007a                                                         ; 2057: 85 7a       .z
    lda l007b                                                         ; 2059: a5 7b       .{
    adc a_hi                                                          ; 205b: 65 75       eu
    sta l007b                                                         ; 205d: 85 7b       .{
c205f:
    ror l007b                                                         ; 205f: 66 7b       f{
    ror l007a                                                         ; 2061: 66 7a       fz
    ror l0079                                                         ; 2063: 66 79       fy
    ror result                                                        ; 2065: 66 78       fx
    dex                                                               ; 2067: ca          .
    bne loop_c204c                                                    ; 2068: d0 e2       ..
    rts                                                               ; 206a: 60          `

sub_c206b:
    ; On Entry:
    ;     dividend, divisor and l007d are inputs
    ; Divide dividend (16 bits) by divisor, giving the quotient in dividend (16 bits)
    ; and the remainder in A
    lda #0                                                            ; 206b: a9 00       ..
    ldx #$10                                                          ; 206d: a2 10       ..
loop_c206f:
    asl dividend                                                      ; 206f: 06 7c       .|
    rol l007d                                                         ; 2071: 26 7d       &}
    rol                                                               ; 2073: 2a          *
    bcs c207a                                                         ; 2074: b0 04       ..
    cmp divisor                                                       ; 2076: c5 7e       .~
    bcc c207e                                                         ; 2078: 90 04       ..
c207a:
    sbc divisor                                                       ; 207a: e5 7e       .~
    inc dividend                                                      ; 207c: e6 7c       .|
c207e:
    dex                                                               ; 207e: ca          .
    bne loop_c206f                                                    ; 207f: d0 ee       ..
    rts                                                               ; 2081: 60          `

sub_c2082:
    ; On Entry:
    ;     n is an input
    ; Set root to the square root of n (16 bits), rounded down
    lda #0                                                            ; 2082: a9 00       ..
    sta root                                                          ; 2084: 85 82       ..
    sta rem                                                           ; 2086: 85 83       ..
    ldx #8                                                            ; 2088: a2 08       ..
loop_c208a:
    sec                                                               ; 208a: 38          8
    lda n_hi                                                          ; 208b: a5 81       ..
    sbc #$40 ; '@'                                                    ; 208d: e9 40       .@
    tay                                                               ; 208f: a8          .
    lda rem                                                           ; 2090: a5 83       ..
    sbc root                                                          ; 2092: e5 82       ..
    bcc c209a                                                         ; 2094: 90 04       ..
    sty n_hi                                                          ; 2096: 84 81       ..
    sta rem                                                           ; 2098: 85 83       ..
c209a:
    rol root                                                          ; 209a: 26 82       &.
    asl n_lo                                                          ; 209c: 06 80       ..
    rol n_hi                                                          ; 209e: 26 81       &.
    rol rem                                                           ; 20a0: 26 83       &.
    asl n_lo                                                          ; 20a2: 06 80       ..
    rol n_hi                                                          ; 20a4: 26 81       &.
    rol rem                                                           ; 20a6: 26 83       &.
    dex                                                               ; 20a8: ca          .
    bne loop_c208a                                                    ; 20a9: d0 df       ..
    rts                                                               ; 20ab: 60          `

sub_c20ac:
    ; On Entry:
    ;     bin is an input
    ; Set bcd (16 bits) to bin in binary-coded decimal
    lda #0                                                            ; 20ac: a9 00       ..
    sta bcd                                                           ; 20ae: 85 85       ..
    sta l0086                                                         ; 20b0: 85 86       ..
    ldx #8                                                            ; 20b2: a2 08       ..
    sed                                                               ; 20b4: f8          .
loop_c20b5:
    asl bin                                                           ; 20b5: 06 84       ..
    lda bcd                                                           ; 20b7: a5 85       ..
    adc bcd                                                           ; 20b9: 65 85       e.
    sta bcd                                                           ; 20bb: 85 85       ..
    lda l0086                                                         ; 20bd: a5 86       ..
    adc l0086                                                         ; 20bf: 65 86       e.
    sta l0086                                                         ; 20c1: 85 86       ..
    dex                                                               ; 20c3: ca          .
    bne loop_c20b5                                                    ; 20c4: d0 ef       ..
    cld                                                               ; 20c6: d8          .
    rts                                                               ; 20c7: 60          `

sub_c20c8:
    ; On Entry:
    ;     A is an input
    ; Convert A from binary-coded decimal
    tax                                                               ; 20c8: aa          .
    and #$0f                                                          ; 20c9: 29 0f       ).
    sta temp                                                          ; 20cb: 85 87       ..
    txa                                                               ; 20cd: 8a          .
    and #$f0                                                          ; 20ce: 29 f0       ).
    lsr                                                               ; 20d0: 4a          J
    sta bcd                                                           ; 20d1: 85 85       ..
    lsr                                                               ; 20d3: 4a          J
    lsr                                                               ; 20d4: 4a          J
    clc                                                               ; 20d5: 18          .   ; Redundant instruction?
    adc bcd                                                           ; 20d6: 65 85       e.
    adc temp                                                          ; 20d8: 65 87       e.
    rts                                                               ; 20da: 60          `

sub_c20db:
    ; On Entry:
    ;     num1 and num2 are inputs
    ; Set A to num1 * num2 / 256, rounded down
    lda #0                                                            ; 20db: a9 00       ..
    ldx #8                                                            ; 20dd: a2 08       ..
loop_c20df:
    lsr num1                                                          ; 20df: 46 70       Fp
    bcc c20e6                                                         ; 20e1: 90 03       ..
    clc                                                               ; 20e3: 18          .
    adc num2                                                          ; 20e4: 65 71       eq
c20e6:
    ror                                                               ; 20e6: 6a          j
    dex                                                               ; 20e7: ca          .
    bne loop_c20df                                                    ; 20e8: d0 f5       ..
    rts                                                               ; 20ea: 60          `

sub_c20eb:
    ; On Entry:
    ;     A is an input
    asl                                                               ; 20eb: 0a          .
    adc #1                                                            ; 20ec: 69 01       i.
    jsr oswrch                                                        ; 20ee: 20 ee ff     ..
    rts                                                               ; 20f1: 60          `

sub_c20f2:
    ; On Entry:
    ;     num1 and num2 are inputs
    ; On Exit:
    ;     X: 0
    lda #0                                                            ; 20f2: a9 00       ..
    ldx #8                                                            ; 20f4: a2 08       ..
loop_c20f6:
    lsr num1                                                          ; 20f6: 46 70       Fp
    bcc c20fd                                                         ; 20f8: 90 03       ..
    clc                                                               ; 20fa: 18          .
    adc num2                                                          ; 20fb: 65 71       eq
c20fd:
    dex                                                               ; 20fd: ca          .
    bne loop_c20f6                                                    ; 20fe: d0 f6       ..
    rts                                                               ; 2100: 60          `

sub_c2101:
    ; On Entry:
    ;     X: 0
    ;     A is an input
    ;     dst and dst+1 are inputs
    ; Set X bytes at the address in dst to A
    ; Set 256 bytes of memory
    ldy #0                                                            ; 2101: a0 00       ..
loop_c2103:
    sta (dst),y                                                       ; 2103: 91 8a       ..
    iny                                                               ; 2105: c8          .
    dex                                                               ; 2106: ca          .
    bne loop_c2103                                                    ; 2107: d0 fa       ..
    rts                                                               ; 2109: 60          `

c210a:
    ; On Entry:
    ;     Y is an input
    ;     dst, dst+1, src and src+1 are inputs
    ; Copy Y bytes from the address in src to the address in dst
    dey                                                               ; 210a: 88          .
    lda (src),y                                                       ; 210b: b1 88       ..
    sta (dst),y                                                       ; 210d: 91 8a       ..
    tya                                                               ; 210f: 98          .
    bne c210a                                                         ; 2110: d0 f8       ..
    rts                                                               ; 2112: 60          `

sub_c2113:
    ; On Entry:
    ;     product_lo, src and src+1 are inputs
    ; On Exit:
    ;     X: 0
    ; Set product (16 bits) to the byte at src * the byte at src+1
    ldy #0                                                            ; 2113: a0 00       ..
    lda (src),y                                                       ; 2115: b1 88       ..
    sta num1                                                          ; 2117: 85 70       .p
    iny                                                               ; 2119: c8          .   ; Y=1
    lda (src),y                                                       ; 211a: b1 88       ..
    sta num2                                                          ; 211c: 85 71       .q
    jmp c202e                                                         ; 211e: 4c 2e 20    L.

sub_c2121:
    ; On Entry:
    ;     a and b are inputs
    ; On Exit:
    ;     X and Y are preserved
    ; Compare a (16 bits) with b (16 bits): the carry set if a >= b, the zero flag if
    ; they're the same
    lda a_hi                                                          ; 2121: a5 75       .u
    cmp b_hi                                                          ; 2123: c5 77       .w
    bne return_1                                                      ; 2125: d0 04       ..
    lda a_lo                                                          ; 2127: a5 74       .t
    cmp b_lo                                                          ; 2129: c5 76       .v
return_1:
    rts                                                               ; 212b: 60          `

sub_c212c:
    ; On Entry:
    ;     X: 0
    ;     Y is an input
    ;     l0000 and l0001 are inputs
    lda l0001,x                                                       ; 212c: b5 01       ..  ; Offset X=0
    cmp l0001,y                                                       ; 212e: d9 01 00    ...
    bne return_2                                                      ; 2131: d0 05       ..
    lda l0000,x                                                       ; 2133: b5 00       ..
    cmp l0000,y                                                       ; 2135: d9 00 00    ...
return_2:
    rts                                                               ; 2138: 60          `

sub_c2139:
    ; On Entry:
    ;     num1, num2, rem and temp are inputs
    lda num1                                                          ; 2139: a5 70       .p
    cmp num2                                                          ; 213b: c5 71       .q
    bne return_3                                                      ; 213d: d0 04       ..
    lda temp                                                          ; 213f: a5 87       ..
    cmp rem                                                           ; 2141: c5 83       ..
return_3:
    rts                                                               ; 2143: 60          `

pydis_end:


; Automatically generated labels:
;     c202e
;     c203b
;     c205f
;     c207a
;     c207e
;     c209a
;     c20e6
;     c20fd
;     c210a
;     l0000
;     l0001
;     l0079
;     l007a
;     l007b
;     l007d
;     l0086
;     loop_c2034
;     loop_c204c
;     loop_c206f
;     loop_c208a
;     loop_c20b5
;     loop_c20df
;     loop_c20f6
;     loop_c2103
;     return_1
;     return_2
;     return_3
;     sub_c2044
;     sub_c206b
;     sub_c2082
;     sub_c20ac
;     sub_c20c8
;     sub_c20db
;     sub_c20eb
;     sub_c20f2
;     sub_c2101
;     sub_c2113
;     sub_c2121
;     sub_c212c
;     sub_c2139

; Stats:
;
;     Total size (Code + Data) = 324 bytes
;     Code                     = 324 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 175
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

