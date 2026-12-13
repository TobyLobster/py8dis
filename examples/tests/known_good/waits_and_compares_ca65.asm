; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
timer   = $0070
limit   = $0071
count   = $0072
l0073   = $0073
ptr     = $0074

; User memory ($0e00-$7fff)
score   = $2100
hiscore = $2103
limits  = $2110

    .org $2000

pydis_start:
start:
    ; Wait until timer is limit or more
    lda timer                                                         ; 2000: a5 70       .p
    cmp limit                                                         ; 2002: c5 71       .q
    bcc start                                                         ; 2004: 90 fa       ..
    ; Wait until timer isn't limit
loop_c2006:
    lda timer                                                         ; 2006: a5 70       .p
    cmp limit                                                         ; 2008: c5 71       .q
    beq loop_c2006                                                    ; 200a: f0 fa       ..
    ; Wait until count (16 bits) is 0
loop_c200c:
    lda count                                                         ; 200c: a5 72       .r
    ora l0073                                                         ; 200e: 05 73       .s
    bne loop_c200c                                                    ; 2010: d0 fa       ..
    ldx #3                                                            ; 2012: a2 03       ..
    ; Wait until timer is less than limits,X
loop_c2014:
    lda timer                                                         ; 2014: a5 70       .p
    cmp limits,x                                                      ; 2016: dd 10 21    ..! ; Offset X=3
    bcs loop_c2014                                                    ; 2019: b0 f9       ..
    ldx #$5a ; 'Z'                                                    ; 201b: a2 5a       .Z
    ; Wait for 629 cycles
loop_c201d:
    dex                                                               ; 201d: ca          .
    cpx #0                                                            ; 201e: e0 00       ..
    bne loop_c201d                                                    ; 2020: d0 fb       ..
    ldy #0                                                            ; 2022: a0 00       ..
    ; Wait for 34 cycles
loop_c2024:
    iny                                                               ; 2024: c8          .
    cpy #5                                                            ; 2025: c0 05       ..
    bne loop_c2024                                                    ; 2027: d0 fb       ..
    ; Compare the 3-byte numbers at score and hiscore (high byte last): go to smaller
    ; if score is smaller, larger if it's larger
    ldx #2                                                            ; 2029: a2 02       ..
loop_c202b:
    lda score,x                                                       ; 202b: bd 00 21    ..!
    cmp hiscore,x                                                     ; 202e: dd 03 21    ..!
    bcc smaller                                                       ; 2031: 90 2a       .*
    bne larger                                                        ; 2033: d0 29       .)
    dex                                                               ; 2035: ca          .
    bpl loop_c202b                                                    ; 2036: 10 f3       ..
    ; Compare the 4-byte numbers at score and (ptr)+2 (high byte first): go to smaller
    ; if score is smaller, larger if it's larger
    ldy #2                                                            ; 2038: a0 02       ..
    ldx #0                                                            ; 203a: a2 00       ..
loop_c203c:
    lda score,x                                                       ; 203c: bd 00 21    ..!
    cmp (ptr),y                                                       ; 203f: d1 74       .t
    bcc smaller                                                       ; 2041: 90 1a       ..
    bne larger                                                        ; 2043: d0 19       ..
    inx                                                               ; 2045: e8          .
    iny                                                               ; 2046: c8          .
    cpy #6                                                            ; 2047: c0 06       ..
    bne loop_c203c                                                    ; 2049: d0 f1       ..
    ldx timer                                                         ; 204b: a6 70       .p
    ldy #2                                                            ; 204d: a0 02       ..
loop_c204f:
    lda score,x                                                       ; 204f: bd 00 21    ..!
    cmp hiscore,y                                                     ; 2052: d9 03 21    ..!
    bcc smaller                                                       ; 2055: 90 06       ..
    bne larger                                                        ; 2057: d0 05       ..
    dex                                                               ; 2059: ca          .
    dey                                                               ; 205a: 88          .
    bpl loop_c204f                                                    ; 205b: 10 f2       ..
smaller:
    rts                                                               ; 205d: 60          `

larger:
    rts                                                               ; 205e: 60          `

pydis_end:


; Automatically generated labels:
;     l0073
;     loop_c2006
;     loop_c200c
;     loop_c2014
;     loop_c201d
;     loop_c2024
;     loop_c202b
;     loop_c203c
;     loop_c204f

; Stats:
;
;     Total size (Code + Data) = 95 bytes
;     Code                     = 95 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 49
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

