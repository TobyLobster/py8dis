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
l2142   = $2142
l2145   = $2145
l3000   = $3000
l3100   = $3100
l4000   = $4000
l4100   = $4100

    .org $2000

pydis_start:
start:
    jsr sub_c202b                                                     ; 2000: 20 2b 20     +
    jsr sub_c2036                                                     ; 2003: 20 36 20     6
    jsr sub_c2040                                                     ; 2006: 20 40 20     @
    jsr sub_c2052                                                     ; 2009: 20 52 20     R
    jsr sub_c206d                                                     ; 200c: 20 6d 20     m
    ; Copy the string at the address in src, and the CR at its end, to the address in
    ; dst
    ; Set Y to the length of the string at the address in src (up to a CR)
    jsr copy_string                                                   ; 200f: 20 7b 20     {
    jsr sub_c2089                                                     ; 2012: 20 89 20     .
    jsr sub_c2097                                                     ; 2015: 20 97 20     .
    jsr sub_c20a1                                                     ; 2018: 20 a1 20     .
    jsr sub_c20ad                                                     ; 201b: 20 ad 20     .
    jsr sub_c20b9                                                     ; 201e: 20 b9 20     .
    jsr sub_c20d8                                                     ; 2021: 20 d8 20     .
    jsr sub_c20ea                                                     ; 2024: 20 ea 20     .
    jsr sub_c20fc                                                     ; 2027: 20 fc 20     .
    rts                                                               ; 202a: 60          `

sub_c202b:
    ldx #7                                                            ; 202b: a2 07       ..
    ; Copy 8 bytes of memory from table1 to workspace
loop_c202d:
    lda table1,x                                                      ; 202d: bd 10 21    ..!
    sta workspace,x                                                   ; 2030: 95 70       .p
    dex                                                               ; 2032: ca          .
    bpl loop_c202d                                                    ; 2033: 10 f8       ..
    rts                                                               ; 2035: 60          `

sub_c2036:
    ; On Entry:
    ;     dst, dst+1, src and src+1 are inputs
    ldy #0                                                            ; 2036: a0 00       ..
    ; Copy 256 bytes of memory from (src) to (dst)
loop_c2038:
    lda (src),y                                                       ; 2038: b1 80       ..
    sta (dst),y                                                       ; 203a: 91 82       ..
    iny                                                               ; 203c: c8          .
    bne loop_c2038                                                    ; 203d: d0 f9       ..
    rts                                                               ; 203f: 60          `

sub_c2040:
    ldx #3                                                            ; 2040: a2 03       ..
    ; Copy 4 bytes of memory from table1 to buffer
    ; Copy 4 bytes of memory from table2 to l2145
loop_c2042:
    lda table1,x                                                      ; 2042: bd 10 21    ..!
    sta buffer,x                                                      ; 2045: 9d 41 21    .A!
    lda table2,x                                                      ; 2048: bd 31 21    .1!
    sta l2145,x                                                       ; 204b: 9d 45 21    .E!
    dex                                                               ; 204e: ca          .
    bpl loop_c2042                                                    ; 204f: 10 f1       ..
    rts                                                               ; 2051: 60          `

sub_c2052:
    ldx #0                                                            ; 2052: a2 00       ..
    ldy #9                                                            ; 2054: a0 09       ..
    ; Copy 10 bytes of memory from table2 (last byte first) to buffer
loop_c2056:
    lda table2,x                                                      ; 2056: bd 31 21    .1!
    sta buffer,y                                                      ; 2059: 99 41 21    .A!
    inx                                                               ; 205c: e8          .
    dey                                                               ; 205d: 88          .
    bpl loop_c2056                                                    ; 205e: 10 f6       ..
    rts                                                               ; 2060: 60          `

up_from_x:
    ; Copy 16-X bytes of memory from table1+X to buffer+X
    lda table1,x                                                      ; 2061: bd 10 21    ..!
    sta buffer,x                                                      ; 2064: 9d 41 21    .A!
    inx                                                               ; 2067: e8          .
    cpx #$10                                                          ; 2068: e0 10       ..
    bne up_from_x                                                     ; 206a: d0 f5       ..
    rts                                                               ; 206c: 60          `

sub_c206d:
    ; On Entry:
    ;     end_index is an input
    ldy #$20 ; ' '                                                    ; 206d: a0 20       .
    ; Copy 32-N bytes of memory from l2111+N to l2142+N, N being end_index
loop_c206f:
    lda table1,y                                                      ; 206f: b9 10 21    ..!
    sta buffer,y                                                      ; 2072: 99 41 21    .A!
    dey                                                               ; 2075: 88          .
    cpy end_index                                                     ; 2076: c4 85       ..
    bne loop_c206f                                                    ; 2078: d0 f5       ..
    rts                                                               ; 207a: 60          `

copy_string:
    ; On Entry:
    ;     dst, dst+1, src and src+1 are inputs
    ; Copy the string at the address in src, and the CR at its end, to the address in
    ; dst
    ; Set Y to the length of the string at the address in src (up to a CR)
    ldy #0                                                            ; 207b: a0 00       ..
loop_c207d:
    lda (src),y                                                       ; 207d: b1 80       ..
    sta (dst),y                                                       ; 207f: 91 82       ..
    cmp #$0d                                                          ; 2081: c9 0d       ..
    beq return_1                                                      ; 2083: f0 03       ..
    iny                                                               ; 2085: c8          .
    bne loop_c207d                                                    ; 2086: d0 f5       ..
return_1:
    rts                                                               ; 2088: 60          `

sub_c2089:
    ldx #0                                                            ; 2089: a2 00       ..
    ; Copy bytes of memory from message to buffer, up to but not including the first 0 (at most 256 bytes)
loop_c208b:
    lda message,x                                                     ; 208b: bd 3b 21    .;!
    beq return_2                                                      ; 208e: f0 06       ..
    sta buffer,x                                                      ; 2090: 9d 41 21    .A!
    inx                                                               ; 2093: e8          .
    bne loop_c208b                                                    ; 2094: d0 f5       ..
return_2:
    rts                                                               ; 2096: 60          `

sub_c2097:
    lda #0                                                            ; 2097: a9 00       ..
    ldx #$0f                                                          ; 2099: a2 0f       ..
    ; Clear 16 bytes of memory from workspace onwards
loop_c209b:
    sta workspace,x                                                   ; 209b: 95 70       .p  ; A=0
    dex                                                               ; 209d: ca          .
    bpl loop_c209b                                                    ; 209e: 10 fb       ..
    rts                                                               ; 20a0: 60          `

sub_c20a1:
    ; On Entry:
    ;     dst, dst+1 and fill_byte are inputs
    lda fill_byte                                                     ; 20a1: a5 84       ..
    ldy #0                                                            ; 20a3: a0 00       ..
    ; Set 40 bytes of memory from (dst) onwards
loop_c20a5:
    sta (dst),y                                                       ; 20a5: 91 82       ..
    iny                                                               ; 20a7: c8          .
    cpy #$28 ; '('                                                    ; 20a8: c0 28       .(
    bne loop_c20a5                                                    ; 20aa: d0 f9       ..
    rts                                                               ; 20ac: 60          `

sub_c20ad:
    ; Copy 8 bytes of memory from table1 to buffer
    ldx #8                                                            ; 20ad: a2 08       ..
loop_c20af:
    lda table1 - 1,x                                                  ; 20af: bd 0f 21    ..!
    sta buffer - 1,x                                                  ; 20b2: 9d 40 21    .@!
    dex                                                               ; 20b5: ca          .
    bne loop_c20af                                                    ; 20b6: d0 f7       ..
    rts                                                               ; 20b8: 60          `

sub_c20b9:
    ; On Entry:
    ;     dst, l0081, l0083 and src are inputs
    ldx #4                                                            ; 20b9: a2 04       ..
    ldy #0                                                            ; 20bb: a0 00       ..
    ; Copy 4 pages of memory from the address in src to the address in dst
c20bd:
    lda (src),y                                                       ; 20bd: b1 80       ..
    sta (dst),y                                                       ; 20bf: 91 82       ..
    iny                                                               ; 20c1: c8          .
    bne c20bd                                                         ; 20c2: d0 f9       ..
    inc l0081                                                         ; 20c4: e6 81       ..
    inc l0083                                                         ; 20c6: e6 83       ..
    dex                                                               ; 20c8: ca          .
    bne c20bd                                                         ; 20c9: d0 f2       ..
    rts                                                               ; 20cb: 60          `

not_known:
    lda table1,x                                                      ; 20cc: bd 10 21    ..!
    sta buffer,x                                                      ; 20cf: 9d 41 21    .A!
    inx                                                               ; 20d2: e8          .
    cpx end_index                                                     ; 20d3: e4 85       ..
    bne not_known                                                     ; 20d5: d0 f5       ..
    rts                                                               ; 20d7: 60          `

sub_c20d8:
    ldx #0                                                            ; 20d8: a2 00       ..
    ; Copy bytes of memory from table1 to buffer, up to and including the first 9 (at most 256 bytes)
loop_c20da:
    lda table1,x                                                      ; 20da: bd 10 21    ..!
    sta buffer,x                                                      ; 20dd: 9d 41 21    .A!
    cmp #9                                                            ; 20e0: c9 09       ..
    beq c20e7                                                         ; 20e2: f0 03       ..
    inx                                                               ; 20e4: e8          .
    bne loop_c20da                                                    ; 20e5: d0 f3       ..
c20e7:
    stx end_index                                                     ; 20e7: 86 85       ..
    rts                                                               ; 20e9: 60          `

sub_c20ea:
    ldx #0                                                            ; 20ea: a2 00       ..
    ; Copy 512 bytes of memory from l3000 to l4000
loop_c20ec:
    lda l3000,x                                                       ; 20ec: bd 00 30    ..0
    sta l4000,x                                                       ; 20ef: 9d 00 40    ..@
    lda l3100,x                                                       ; 20f2: bd 00 31    ..1
    sta l4100,x                                                       ; 20f5: 9d 00 41    ..A
    inx                                                               ; 20f8: e8          .
    bne loop_c20ec                                                    ; 20f9: d0 f1       ..
    rts                                                               ; 20fb: 60          `

sub_c20fc:
    ldx #3                                                            ; 20fc: a2 03       ..
    ; Swap 4 bytes of memory at table2 with buffer
loop_c20fe:
    lda table2,x                                                      ; 20fe: bd 31 21    .1!
    pha                                                               ; 2101: 48          H
    lda buffer,x                                                      ; 2102: bd 41 21    .A!
    sta table2,x                                                      ; 2105: 9d 31 21    .1!
    pla                                                               ; 2108: 68          h
    sta buffer,x                                                      ; 2109: 9d 41 21    .A!
    dex                                                               ; 210c: ca          .
    bpl loop_c20fe                                                    ; 210d: 10 ef       ..
    rts                                                               ; 210f: 60          `

; A table of 8 bytes, indexed by X (1 to 8), read at $20af
; A table of 8 bytes, indexed by X (0 to 7), read at $202d and $2042
table1:
l2111 = table1+1
    .byte 1, 2, 3, 4, 5, 6, 7, 8                                      ; 2110: 01 02 03... ...
    .byte   9, $0a, $0b, $0c, $0d, $0e, $0f, $10, $11, $12, $13, $14  ; 2118: 09 0a 0b... ...
    .byte $15, $16, $17, $18, $19, $1a, $1b, $1c, $1d, $1e, $1f, $20  ; 2124: 15 16 17... ...
    .byte $21                                                         ; 2130: 21          !
; A table of 4 bytes, indexed by X (0 to 3), read at $2048 and $20fe, and written at $2105
table2:
    .byte $a0, $a1, $a2, $a3                                          ; 2131: a0 a1 a2... ...
    .byte $a4, $a5, $a6, $a7, $a8, $a9                                ; 2135: a4 a5 a6... ...
message:
    .byte "HELLO"                                                     ; 213b: 48 45 4c... HEL
    .byte 0                                                           ; 2140: 00          .
buffer:
pydis_end:

.assert (buffer - 1) = $2140, error, "Assertion failed: buffer - 1 = $2140"
.assert (table1 - 1) = $210f, error, "Assertion failed: table1 - 1 = $210f"

; Automatically generated labels:
;     c20bd
;     c20e7
;     l0081
;     l0083
;     l2111
;     l2142
;     l2145
;     l3000
;     l3100
;     l4000
;     l4100
;     loop_c202d
;     loop_c2038
;     loop_c2042
;     loop_c2056
;     loop_c206f
;     loop_c207d
;     loop_c208b
;     loop_c209b
;     loop_c20a5
;     loop_c20af
;     loop_c20da
;     loop_c20ec
;     loop_c20fe
;     return_1
;     return_2
;     sub_c202b
;     sub_c2036
;     sub_c2040
;     sub_c2052
;     sub_c206d
;     sub_c2089
;     sub_c2097
;     sub_c20a1
;     sub_c20ad
;     sub_c20b9
;     sub_c20d8
;     sub_c20ea
;     sub_c20fc

; Stats:
;
;     Total size (Code + Data) = 321 bytes
;     Code                     = 272 bytes (85%)
;     Data                     = 49 bytes (15%)
;
;     Number of instructions   = 134
;     Number of data bytes     = 44 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 5 bytes
;     Number of strings        = 1

