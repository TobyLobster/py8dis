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
    .word sub_c2022, sub_c202c, sub_c203a, sub_c2041, sub_c204b       ; 2000: 22 20 2c... " ,
    .word sub_c2057, sub_c2061, sub_c2067, sub_c206d, sub_c2073       ; 200a: 57 20 61... W a
    .word sub_c2079, sub_c2083, sub_c2091, sub_c20a2, sub_c20b2       ; 2014: 79 20 83... y .
    .word sub_c20c2,     c20d3                                        ; 201e: c2 20 d3... . .

sub_c2022:
    ; Convert A (0 to 15) to a hex digit ('0' to '9', 'A' to 'F')
    cld                                                               ; 2022: d8          .
    cmp #$0a                                                          ; 2023: c9 0a       ..
    bcc c2029                                                         ; 2025: 90 02       ..
    adc #6                                                            ; 2027: 69 06       i.  ; Carry is set, so adding 7
c2029:
    adc #$30 ; '0'                                                    ; 2029: 69 30       i0
    rts                                                               ; 202b: 60          `

sub_c202c:
    ; Convert the low 4 bits of A to a hex digit ('0' to '9', 'A' to 'F')
    cld                                                               ; 202c: d8          .
    and #$0f                                                          ; 202d: 29 0f       ).
    cmp #$0a                                                          ; 202f: c9 0a       ..
    bcc c2035                                                         ; 2031: 90 02       ..
    adc #6                                                            ; 2033: 69 06       i.  ; Carry is set, so adding 7
c2035:
    adc #$30 ; '0'                                                    ; 2035: 69 30       i0
    jmp lffee                                                         ; 2037: 4c ee ff    L..

sub_c203a:
    ; Convert A (0 to 15) to a hex digit ('0' to '9', 'A' to 'F'), using decimal mode
    sed                                                               ; 203a: f8          .
    cmp #$0a                                                          ; 203b: c9 0a       ..
    adc #$30 ; '0'                                                    ; 203d: 69 30       i0
    cld                                                               ; 203f: d8          .
    rts                                                               ; 2040: 60          `

sub_c2041:
    ; Convert A (0 to 15) to a hex digit ('0' to '9', 'a' to 'f')
    cld                                                               ; 2041: d8          .
    cmp #$0a                                                          ; 2042: c9 0a       ..
    bcc c2048                                                         ; 2044: 90 02       ..
    adc #$26 ; '&'                                                    ; 2046: 69 26       i&  ; Carry is set, so adding 39
c2048:
    adc #$30 ; '0'                                                    ; 2048: 69 30       i0
    rts                                                               ; 204a: 60          `

sub_c204b:
    ; Convert the low 4 bits of A to a hex digit ('0' to '9', 'A' to 'F', with bit 7
    ; set)
    cld                                                               ; 204b: d8          .
    and #$0f                                                          ; 204c: 29 0f       ).
    ora #$b0                                                          ; 204e: 09 b0       ..
    cmp #$ba                                                          ; 2050: c9 ba       ..
    bcc return_1                                                      ; 2052: 90 02       ..
    adc #6                                                            ; 2054: 69 06       i.  ; Carry is set, so adding 7
return_1:
    rts                                                               ; 2056: 60          `

sub_c2057:
    cld                                                               ; 2057: d8          .
    cmp #$0a                                                          ; 2058: c9 0a       ..
    bcc c205e                                                         ; 205a: 90 02       ..
    adc #5                                                            ; 205c: 69 05       i.  ; Carry is set, so adding 6
c205e:
    adc #$30 ; '0'                                                    ; 205e: 69 30       i0
    rts                                                               ; 2060: 60          `

sub_c2061:
    ; Negate A
    eor #$ff                                                          ; 2061: 49 ff       I.
    clc                                                               ; 2063: 18          .
    adc #1                                                            ; 2064: 69 01       i.
    rts                                                               ; 2066: 60          `

sub_c2067:
    ; Set A to 9 - A
    eor #$ff                                                          ; 2067: 49 ff       I.
    sec                                                               ; 2069: 38          8
    adc #9                                                            ; 206a: 69 09       i.  ; Carry is set, so adding 10
    rts                                                               ; 206c: 60          `

sub_c206d:
    ; Set A to count - A
    eor #$ff                                                          ; 206d: 49 ff       I.
    sec                                                               ; 206f: 38          8
    adc count                                                         ; 2070: 65 74       et  ; +1 because carry is set
    rts                                                               ; 2072: 60          `

sub_c2073:
    clc                                                               ; 2073: 18          .
    ; Negate A
    eor #$ff                                                          ; 2074: 49 ff       I.
    adc #1                                                            ; 2076: 69 01       i.
    rts                                                               ; 2078: 60          `

sub_c2079:
    cmp #0                                                            ; 2079: c9 00       ..
    bpl c207f                                                         ; 207b: 10 02       ..
    eor #$ff                                                          ; 207d: 49 ff       I.
c207f:
    clc                                                               ; 207f: 18          .
    adc #1                                                            ; 2080: 69 01       i.
    rts                                                               ; 2082: 60          `

sub_c2083:
    ; Set vol to -A (16 bits)
    eor #$ff                                                          ; 2083: 49 ff       I.
    clc                                                               ; 2085: 18          .
    adc #1                                                            ; 2086: 69 01       i.
    sta vol_lo                                                        ; 2088: 85 75       .u
    lda #$ff                                                          ; 208a: a9 ff       ..
    adc #0                                                            ; 208c: 69 00       i.
    sta vol_hi                                                        ; 208e: 85 76       .v
    rts                                                               ; 2090: 60          `

sub_c2091:
    ldy #0                                                            ; 2091: a0 00       ..
    ; Copy X pages of memory from the address in src to the address in dst
c2093:
    lda (src),y                                                       ; 2093: b1 70       .p
    sta (dst),y                                                       ; 2095: 91 72       .r
    iny                                                               ; 2097: c8          .
    bne c2093                                                         ; 2098: d0 f9       ..
    inc l0071                                                         ; 209a: e6 71       .q
    inc l0073                                                         ; 209c: e6 73       .s
    dex                                                               ; 209e: ca          .
    bne c2093                                                         ; 209f: d0 f2       ..
    rts                                                               ; 20a1: 60          `

sub_c20a2:
    ldx #4                                                            ; 20a2: a2 04       ..
    ldy #0                                                            ; 20a4: a0 00       ..
    tya                                                               ; 20a6: 98          .   ; A=0
    ; Clear 4 pages of memory at the address in dst
c20a7:
    sta (dst),y                                                       ; 20a7: 91 72       .r  ; A=0
    iny                                                               ; 20a9: c8          .
    bne c20a7                                                         ; 20aa: d0 fb       ..
    inc l0073                                                         ; 20ac: e6 73       .s
    dex                                                               ; 20ae: ca          .
    bne c20a7                                                         ; 20af: d0 f6       ..
    rts                                                               ; 20b1: 60          `

sub_c20b2:
    ldy #0                                                            ; 20b2: a0 00       ..
    ; Set N pages of memory at the address in dst to $20, N being count (0 for 256)
c20b4:
    lda #$20 ; ' '                                                    ; 20b4: a9 20       .
    sta (dst),y                                                       ; 20b6: 91 72       .r
    iny                                                               ; 20b8: c8          .
    bne c20b4                                                         ; 20b9: d0 f9       ..
    inc l0073                                                         ; 20bb: e6 73       .s
    dec count                                                         ; 20bd: c6 74       .t
    bne c20b4                                                         ; 20bf: d0 f3       ..
    rts                                                               ; 20c1: 60          `

sub_c20c2:
    ldy #0                                                            ; 20c2: a0 00       ..
    ; Copy X pages of memory from the address in src to the address in dst
loop_c20c4:
    lda (src),y                                                       ; 20c4: b1 70       .p
    sta (dst),y                                                       ; 20c6: 91 72       .r
    iny                                                               ; 20c8: c8          .
    bne c20d0                                                         ; 20c9: d0 05       ..
    inc l0071                                                         ; 20cb: e6 71       .q
    inc l0073                                                         ; 20cd: e6 73       .s
    dex                                                               ; 20cf: ca          .
c20d0:
    bne loop_c20c4                                                    ; 20d0: d0 f2       ..
    rts                                                               ; 20d2: 60          `

c20d3:
    lda (src),y                                                       ; 20d3: b1 70       .p
    sta (dst),y                                                       ; 20d5: 91 72       .r
    iny                                                               ; 20d7: c8          .
    bne c20d3                                                         ; 20d8: d0 f9       ..
    inc l0071                                                         ; 20da: e6 71       .q
    inc l0073                                                         ; 20dc: e6 73       .s
    dex                                                               ; 20de: ca          .
    bne c20d3                                                         ; 20df: d0 f2       ..
    rts                                                               ; 20e1: 60          `

pydis_end:

.assert (c20d3) = $20d3, error, "Assertion failed: c20d3 = $20d3"
.assert (sub_c2022) = $2022, error, "Assertion failed: sub_c2022 = $2022"
.assert (sub_c202c) = $202c, error, "Assertion failed: sub_c202c = $202c"
.assert (sub_c203a) = $203a, error, "Assertion failed: sub_c203a = $203a"
.assert (sub_c2041) = $2041, error, "Assertion failed: sub_c2041 = $2041"
.assert (sub_c204b) = $204b, error, "Assertion failed: sub_c204b = $204b"
.assert (sub_c2057) = $2057, error, "Assertion failed: sub_c2057 = $2057"
.assert (sub_c2061) = $2061, error, "Assertion failed: sub_c2061 = $2061"
.assert (sub_c2067) = $2067, error, "Assertion failed: sub_c2067 = $2067"
.assert (sub_c206d) = $206d, error, "Assertion failed: sub_c206d = $206d"
.assert (sub_c2073) = $2073, error, "Assertion failed: sub_c2073 = $2073"
.assert (sub_c2079) = $2079, error, "Assertion failed: sub_c2079 = $2079"
.assert (sub_c2083) = $2083, error, "Assertion failed: sub_c2083 = $2083"
.assert (sub_c2091) = $2091, error, "Assertion failed: sub_c2091 = $2091"
.assert (sub_c20a2) = $20a2, error, "Assertion failed: sub_c20a2 = $20a2"
.assert (sub_c20b2) = $20b2, error, "Assertion failed: sub_c20b2 = $20b2"
.assert (sub_c20c2) = $20c2, error, "Assertion failed: sub_c20c2 = $20c2"

; Automatically generated labels:
;     c2029
;     c2035
;     c2048
;     c205e
;     c207f
;     c2093
;     c20a7
;     c20b4
;     c20d0
;     c20d3
;     l0071
;     l0073
;     lffee
;     loop_c20c4
;     return_1
;     sub_c2022
;     sub_c202c
;     sub_c203a
;     sub_c2041
;     sub_c204b
;     sub_c2057
;     sub_c2061
;     sub_c2067
;     sub_c206d
;     sub_c2073
;     sub_c2079
;     sub_c2083
;     sub_c2091
;     sub_c20a2
;     sub_c20b2
;     sub_c20c2

; Stats:
;
;     Total size (Code + Data) = 226 bytes
;     Code                     = 192 bytes (85%)
;     Data                     = 34 bytes (15%)
;
;     Number of instructions   = 115
;     Number of data bytes     = 0 bytes
;     Number of data words     = 34 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

