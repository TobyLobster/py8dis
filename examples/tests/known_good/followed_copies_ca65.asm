; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
workspace   = $0070
src         = $0080
l0081       = $0081
dst         = $0082
l0083       = $0083
fill_byte   = $0084
end_index   = $0085

; Other
l2174   = $2174
l2177   = $2177
l3000   = $3000
l3006   = $3006
l3010   = $3010
l3100   = $3100
l3180   = $3180
l3400   = $3400
l3500   = $3500
l4000   = $4000
l4100   = $4100

    .org $2000

pydis_start:
start:
    jsr sub_c202e                                                     ; 2000: 20 2e 20     .
    jsr sub_c2039                                                     ; 2003: 20 39 20     9
    jsr sub_c2043                                                     ; 2006: 20 43 20     C
    jsr sub_c2055                                                     ; 2009: 20 55 20     U
    jsr sub_c2070                                                     ; 200c: 20 70 20     p
    ; Copy the string at the address in src, and the CR at its end, to the address in
    ; dst
    ; Set Y to the length of the string at the address in src (up to a CR)
    jsr copy_string                                                   ; 200f: 20 7e 20     ~
    jsr sub_c208c                                                     ; 2012: 20 8c 20     .
    jsr sub_c209a                                                     ; 2015: 20 9a 20     .
    jsr sub_c20a4                                                     ; 2018: 20 a4 20     .
    jsr sub_c20b0                                                     ; 201b: 20 b0 20     .
    jsr sub_c20bc                                                     ; 201e: 20 bc 20     .
    jsr sub_c20db                                                     ; 2021: 20 db 20     .
    jsr sub_c20ed                                                     ; 2024: 20 ed 20     .
    jsr sub_c20ff                                                     ; 2027: 20 ff 20     .
    jsr sub_c2113                                                     ; 202a: 20 13 21     .!
    rts                                                               ; 202d: 60          `

sub_c202e:
    ; Copy 8 bytes of memory from table1 to workspace
    ldx #7                                                            ; 202e: a2 07       ..
loop_c2030:
    lda table1,x                                                      ; 2030: bd 42 21    .B!
    sta workspace,x                                                   ; 2033: 95 70       .p
    dex                                                               ; 2035: ca          .
    bpl loop_c2030                                                    ; 2036: 10 f8       ..
    rts                                                               ; 2038: 60          `

sub_c2039:
    ; On Entry:
    ;     dst, dst+1, src and src+1 are inputs
    ldy #0                                                            ; 2039: a0 00       ..
    ; Copy 256 bytes of memory from (src) to (dst)
loop_c203b:
    lda (src),y                                                       ; 203b: b1 80       ..
    sta (dst),y                                                       ; 203d: 91 82       ..
    iny                                                               ; 203f: c8          .
    bne loop_c203b                                                    ; 2040: d0 f9       ..
    rts                                                               ; 2042: 60          `

sub_c2043:
    ; Copy 4 bytes of memory from table1 to buffer
    ; Copy 4 bytes of memory from table2 to l2177
    ldx #3                                                            ; 2043: a2 03       ..
loop_c2045:
    lda table1,x                                                      ; 2045: bd 42 21    .B!
    sta buffer,x                                                      ; 2048: 9d 73 21    .s!
    lda table2,x                                                      ; 204b: bd 63 21    .c!
    sta l2177,x                                                       ; 204e: 9d 77 21    .w!
    dex                                                               ; 2051: ca          .
    bpl loop_c2045                                                    ; 2052: 10 f1       ..
    rts                                                               ; 2054: 60          `

sub_c2055:
    ; Copy 10 bytes of memory from table2 (last byte first) to buffer
    ldx #0                                                            ; 2055: a2 00       ..
    ldy #9                                                            ; 2057: a0 09       ..
loop_c2059:
    lda table2,x                                                      ; 2059: bd 63 21    .c!
    sta buffer,y                                                      ; 205c: 99 73 21    .s!
    inx                                                               ; 205f: e8          .
    dey                                                               ; 2060: 88          .
    bpl loop_c2059                                                    ; 2061: 10 f6       ..
    rts                                                               ; 2063: 60          `

up_from_x:
    ; Copy 16-X bytes of memory from table1+X to buffer+X
    lda table1,x                                                      ; 2064: bd 42 21    .B!
    sta buffer,x                                                      ; 2067: 9d 73 21    .s!
    inx                                                               ; 206a: e8          .
    cpx #$10                                                          ; 206b: e0 10       ..
    bne up_from_x                                                     ; 206d: d0 f5       ..
    rts                                                               ; 206f: 60          `

sub_c2070:
    ; On Entry:
    ;     end_index is an input
    ldy #$20 ; ' '                                                    ; 2070: a0 20       .
    ; Copy 32-N bytes of memory from l2143+N to l2174+N, N being end_index
loop_c2072:
    lda table1,y                                                      ; 2072: b9 42 21    .B!
    sta buffer,y                                                      ; 2075: 99 73 21    .s!
    dey                                                               ; 2078: 88          .
    cpy end_index                                                     ; 2079: c4 85       ..
    bne loop_c2072                                                    ; 207b: d0 f5       ..
    rts                                                               ; 207d: 60          `

copy_string:
    ; On Entry:
    ;     dst, dst+1, src and src+1 are inputs
    ; Copy the string at the address in src, and the CR at its end, to the address in
    ; dst
    ; Set Y to the length of the string at the address in src (up to a CR)
    ldy #0                                                            ; 207e: a0 00       ..
loop_c2080:
    lda (src),y                                                       ; 2080: b1 80       ..
    sta (dst),y                                                       ; 2082: 91 82       ..
    cmp #$0d                                                          ; 2084: c9 0d       ..
    beq return_1                                                      ; 2086: f0 03       ..
    iny                                                               ; 2088: c8          .
    bne loop_c2080                                                    ; 2089: d0 f5       ..
return_1:
    rts                                                               ; 208b: 60          `

sub_c208c:
    ; Copy bytes of memory from message to buffer, up to but not including the first 0 (at most 256 bytes)
    ldx #0                                                            ; 208c: a2 00       ..
loop_c208e:
    lda message,x                                                     ; 208e: bd 6d 21    .m!
    beq return_2                                                      ; 2091: f0 06       ..
    sta buffer,x                                                      ; 2093: 9d 73 21    .s!
    inx                                                               ; 2096: e8          .
    bne loop_c208e                                                    ; 2097: d0 f5       ..
return_2:
    rts                                                               ; 2099: 60          `

sub_c209a:
    ; Clear 16 bytes of memory at workspace
    lda #0                                                            ; 209a: a9 00       ..
    ldx #$0f                                                          ; 209c: a2 0f       ..
loop_c209e:
    sta workspace,x                                                   ; 209e: 95 70       .p  ; A=0
    dex                                                               ; 20a0: ca          .
    bpl loop_c209e                                                    ; 20a1: 10 fb       ..
    rts                                                               ; 20a3: 60          `

sub_c20a4:
    ; On Entry:
    ;     dst, dst+1 and fill_byte are inputs
    lda fill_byte                                                     ; 20a4: a5 84       ..
    ; Set 40 bytes of memory at (dst) to A
    ldy #0                                                            ; 20a6: a0 00       ..
loop_c20a8:
    sta (dst),y                                                       ; 20a8: 91 82       ..
    iny                                                               ; 20aa: c8          .
    cpy #$28 ; '('                                                    ; 20ab: c0 28       .(
    bne loop_c20a8                                                    ; 20ad: d0 f9       ..
    rts                                                               ; 20af: 60          `

sub_c20b0:
    ; Copy 8 bytes of memory from table1 to buffer
    ldx #8                                                            ; 20b0: a2 08       ..
loop_c20b2:
    lda table1 - 1,x                                                  ; 20b2: bd 41 21    .A!
    sta buffer - 1,x                                                  ; 20b5: 9d 72 21    .r!
    dex                                                               ; 20b8: ca          .
    bne loop_c20b2                                                    ; 20b9: d0 f7       ..
    rts                                                               ; 20bb: 60          `

sub_c20bc:
    ; On Entry:
    ;     dst, l0081, l0083 and src are inputs
    ldx #4                                                            ; 20bc: a2 04       ..
    ldy #0                                                            ; 20be: a0 00       ..
    ; Copy 4 pages of memory from the address in src to the address in dst
c20c0:
    lda (src),y                                                       ; 20c0: b1 80       ..
    sta (dst),y                                                       ; 20c2: 91 82       ..
    iny                                                               ; 20c4: c8          .
    bne c20c0                                                         ; 20c5: d0 f9       ..
    inc l0081                                                         ; 20c7: e6 81       ..
    inc l0083                                                         ; 20c9: e6 83       ..
    dex                                                               ; 20cb: ca          .
    bne c20c0                                                         ; 20cc: d0 f2       ..
    rts                                                               ; 20ce: 60          `

not_known:
    lda table1,x                                                      ; 20cf: bd 42 21    .B!
    sta buffer,x                                                      ; 20d2: 9d 73 21    .s!
    inx                                                               ; 20d5: e8          .
    cpx end_index                                                     ; 20d6: e4 85       ..
    bne not_known                                                     ; 20d8: d0 f5       ..
    rts                                                               ; 20da: 60          `

sub_c20db:
    ; Copy bytes of memory from table1 to buffer, up to and including the first 9 (at most 256 bytes)
    ldx #0                                                            ; 20db: a2 00       ..
loop_c20dd:
    lda table1,x                                                      ; 20dd: bd 42 21    .B!
    sta buffer,x                                                      ; 20e0: 9d 73 21    .s!
    cmp #9                                                            ; 20e3: c9 09       ..
    beq c20ea                                                         ; 20e5: f0 03       ..
    inx                                                               ; 20e7: e8          .
    bne loop_c20dd                                                    ; 20e8: d0 f3       ..
c20ea:
    stx end_index                                                     ; 20ea: 86 85       ..
    rts                                                               ; 20ec: 60          `

sub_c20ed:
    ; Copy 512 bytes of memory from l3000 to l4000
    ldx #0                                                            ; 20ed: a2 00       ..
loop_c20ef:
    lda l3000,x                                                       ; 20ef: bd 00 30    ..0
    sta l4000,x                                                       ; 20f2: 9d 00 40    ..@
    lda l3100,x                                                       ; 20f5: bd 00 31    ..1
    sta l4100,x                                                       ; 20f8: 9d 00 41    ..A
    inx                                                               ; 20fb: e8          .
    bne loop_c20ef                                                    ; 20fc: d0 f1       ..
    rts                                                               ; 20fe: 60          `

sub_c20ff:
    ; Swap 4 bytes of memory at table2 with buffer
    ldx #3                                                            ; 20ff: a2 03       ..
loop_c2101:
    lda table2,x                                                      ; 2101: bd 63 21    .c!
    pha                                                               ; 2104: 48          H
    lda buffer,x                                                      ; 2105: bd 73 21    .s!
    sta table2,x                                                      ; 2108: 9d 63 21    .c!
    pla                                                               ; 210b: 68          h
    sta buffer,x                                                      ; 210c: 9d 73 21    .s!
    dex                                                               ; 210f: ca          .
    bpl loop_c2101                                                    ; 2110: 10 ef       ..
    rts                                                               ; 2112: 60          `

sub_c2113:
    lda #0                                                            ; 2113: a9 00       ..
    tay                                                               ; 2115: a8          .   ; Y=0 ; Technically not needed, given the existing callers
    ; Clear 640 bytes of memory at l3000
    ; Clear 512 bytes of memory at l3400
loop_c2116:
    sta l3000,y                                                       ; 2116: 99 00 30    ..0 ; A=0
    sta l3100,y                                                       ; 2119: 99 00 31    ..1
    sta l3180,y                                                       ; 211c: 99 80 31    ..1
    sta l3400,y                                                       ; 211f: 99 00 34    ..4
    sta l3500,y                                                       ; 2122: 99 00 35    ..5
    iny                                                               ; 2125: c8          .
    bne loop_c2116                                                    ; 2126: d0 ee       ..
    rts                                                               ; 2128: 60          `

part_way:
    ; Copy 4 bytes of memory from (src)+12 to l2177
    ldy #$0c                                                          ; 2129: a0 0c       ..
loop_c212b:
    lda (src),y                                                       ; 212b: b1 80       ..
    sta l2177 - 12,y                                                  ; 212d: 99 6b 21    .k!
    iny                                                               ; 2130: c8          .
    cpy #$10                                                          ; 2131: c0 10       ..
    bcc loop_c212b                                                    ; 2133: 90 f6       ..
    rts                                                               ; 2135: 60          `

below_x:
    ; Set 10 bytes of memory at l3006+X to 9
    lda #9                                                            ; 2136: a9 09       ..
    ldy #9                                                            ; 2138: a0 09       ..
loop_c213a:
    dex                                                               ; 213a: ca          .
    sta l3010,x                                                       ; 213b: 9d 10 30    ..0 ; A=9
    dey                                                               ; 213e: 88          .
    bpl loop_c213a                                                    ; 213f: 10 f9       ..
    rts                                                               ; 2141: 60          `

; A table of 8 bytes, indexed by X (1 to 8), read at $20b2
; A table of 8 bytes, indexed by X (0 to 7), read at $2030 and $2045
table1:
l2143 = table1+1
    .byte 1, 2, 3, 4, 5, 6, 7, 8                                      ; 2142: 01 02 03... ...
    .byte   9, $0a, $0b, $0c, $0d, $0e, $0f, $10, $11, $12, $13, $14  ; 214a: 09 0a 0b... ...
    .byte $15, $16, $17, $18, $19, $1a, $1b, $1c, $1d, $1e, $1f, $20  ; 2156: 15 16 17... ...
    .byte $21                                                         ; 2162: 21          !
; A table of 4 bytes, indexed by X (0 to 3), read at $204b and $2101, and written at $2108
table2:
    .byte $a0, $a1, $a2, $a3                                          ; 2163: a0 a1 a2... ...
    .byte $a4, $a5, $a6, $a7                                          ; 2167: a4 a5 a6... ...
    .byte $a8, $a9                                                    ; 216b: a8 a9       ..
message:
    .byte "HELLO"                                                     ; 216d: 48 45 4c... HEL
    .byte 0                                                           ; 2172: 00          .
buffer:
pydis_end:

.assert (buffer - 1) = $2172, error, "Assertion failed: buffer - 1 = $2172"
.assert (l2177 - 12) = $216b, error, "Assertion failed: l2177 - 12 = $216b"
.assert (table1 - 1) = $2141, error, "Assertion failed: table1 - 1 = $2141"

; Automatically generated labels:
;     c20c0
;     c20ea
;     l0081
;     l0083
;     l2143
;     l2174
;     l2177
;     l3000
;     l3006
;     l3010
;     l3100
;     l3180
;     l3400
;     l3500
;     l4000
;     l4100
;     loop_c2030
;     loop_c203b
;     loop_c2045
;     loop_c2059
;     loop_c2072
;     loop_c2080
;     loop_c208e
;     loop_c209e
;     loop_c20a8
;     loop_c20b2
;     loop_c20dd
;     loop_c20ef
;     loop_c2101
;     loop_c2116
;     loop_c212b
;     loop_c213a
;     return_1
;     return_2
;     sub_c202e
;     sub_c2039
;     sub_c2043
;     sub_c2055
;     sub_c2070
;     sub_c208c
;     sub_c209a
;     sub_c20a4
;     sub_c20b0
;     sub_c20bc
;     sub_c20db
;     sub_c20ed
;     sub_c20ff
;     sub_c2113

; Stats:
;
;     Total size (Code + Data) = 371 bytes
;     Code                     = 322 bytes (87%)
;     Data                     = 49 bytes (13%)
;
;     Number of instructions   = 159
;     Number of data bytes     = 44 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 5 bytes
;     Number of strings        = 1

