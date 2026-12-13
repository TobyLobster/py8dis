; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Constants
cr  = 13

; Memory locations

; Zero page ($0000-$00ff)
ptr     = $0070
key     = $0072
found   = $0073

    .org $2000

pydis_start:
start:
    ; Search 6 bytes from table for key
    ldy #0                                                            ; 2000: a0 00       ..
loop_c2002:
    lda table,y                                                       ; 2002: b9 9f 20    ..
    cmp key                                                           ; 2005: c5 72       .r
    beq c200e                                                         ; 2007: f0 05       ..
    iny                                                               ; 2009: c8          .
    cpy #6                                                            ; 200a: c0 06       ..
    bne loop_c2002                                                    ; 200c: d0 f4       ..
c200e:
    ; Search 8 bytes from table (last byte first) for key
    ldx #7                                                            ; 200e: a2 07       ..
loop_c2010:
    lda table,x                                                       ; 2010: bd 9f 20    ..
    cmp key                                                           ; 2013: c5 72       .r
    beq c201a                                                         ; 2015: f0 03       ..
    dex                                                               ; 2017: ca          .
    bpl loop_c2010                                                    ; 2018: 10 f6       ..
c201a:
    ; Search the bytes from (ptr)+2 (every 3rd byte) for key, up to a 0
    ldy #2                                                            ; 201a: a0 02       ..
loop_c201c:
    lda (ptr),y                                                       ; 201c: b1 70       .p
    beq c2029                                                         ; 201e: f0 09       ..
    cmp key                                                           ; 2020: c5 72       .r
    beq c2029                                                         ; 2022: f0 05       ..
    iny                                                               ; 2024: c8          .
    iny                                                               ; 2025: c8          .
    iny                                                               ; 2026: c8          .
    bne loop_c201c                                                    ; 2027: d0 f3       ..
c2029:
    ; Search 7 bytes from l20a0 (last byte first) for a byte whose bits $aa are $28
    ldy #0                                                            ; 2029: a0 00       ..
    ldx #7                                                            ; 202b: a2 07       ..
loop_c202d:
    lda table,x                                                       ; 202d: bd 9f 20    ..
    and #$aa                                                          ; 2030: 29 aa       ).
    cmp #$28 ; '('                                                    ; 2032: c9 28       .(
    beq c203c                                                         ; 2034: f0 06       ..
    dex                                                               ; 2036: ca          .
    iny                                                               ; 2037: c8          .
    cpy #7                                                            ; 2038: c0 07       ..
    bne loop_c202d                                                    ; 203a: d0 f1       ..
c203c:
    ; Search the bytes from text for $41 or $42
    ldx #0                                                            ; 203c: a2 00       ..
loop_c203e:
    lda text,x                                                        ; 203e: bd ab 20    ..
    cmp #$41 ; 'A'                                                    ; 2041: c9 41       .A
    beq c204d                                                         ; 2043: f0 08       ..
    cmp #$42 ; 'B'                                                    ; 2045: c9 42       .B
    beq c204d                                                         ; 2047: f0 04       ..
    inx                                                               ; 2049: e8          .
    jmp loop_c203e                                                    ; 204a: 4c 3e 20    L>

c204d:
    lda key                                                           ; 204d: a5 72       .r
    ; Search the bytes from l20a8 down for A
    ldx #$0a                                                          ; 204f: a2 0a       ..
loop_c2051:
    dex                                                               ; 2051: ca          .
    cmp table,x                                                       ; 2052: dd 9f 20    ..
    bne loop_c2051                                                    ; 2055: d0 fa       ..
    ; Search 4 bytes from table for key
    ldy #0                                                            ; 2057: a0 00       ..
loop_c2059:
    lda key                                                           ; 2059: a5 72       .r
    cmp table,y                                                       ; 205b: d9 9f 20    ..
    beq c2065                                                         ; 205e: f0 05       ..
    iny                                                               ; 2060: c8          .
    cpy #4                                                            ; 2061: c0 04       ..
    bcc loop_c2059                                                    ; 2063: 90 f4       ..
c2065:
    ldy #0                                                            ; 2065: a0 00       ..
loop_c2067:
    lda table,y                                                       ; 2067: b9 9f 20    ..
    sta found                                                         ; 206a: 85 73       .s
    cmp key                                                           ; 206c: c5 72       .r
    beq c2075                                                         ; 206e: f0 05       ..
    iny                                                               ; 2070: c8          .
    cpy #4                                                            ; 2071: c0 04       ..
    bne loop_c2067                                                    ; 2073: d0 f2       ..
c2075:
    ; Search the bytes from (ptr)+1 for cr
    ldy #0                                                            ; 2075: a0 00       ..
    lda #cr                                                           ; 2077: a9 0d       ..
loop_c2079:
    iny                                                               ; 2079: c8          .
    cmp (ptr),y                                                       ; 207a: d1 70       .p
    bne loop_c2079                                                    ; 207c: d0 fb       ..
    lda key                                                           ; 207e: a5 72       .r
    ; Search 9 bytes from table for a byte of A or more
    ldy #0                                                            ; 2080: a0 00       ..
loop_c2082:
    cmp table,y                                                       ; 2082: d9 9f 20    ..
    bcc c208e                                                         ; 2085: 90 07       ..
    beq c208e                                                         ; 2087: f0 05       ..
    iny                                                               ; 2089: c8          .
    cpy #9                                                            ; 208a: c0 09       ..
    bcc loop_c2082                                                    ; 208c: 90 f4       ..
c208e:
    ; Search 9 bytes from table for a byte of key or less
    ldy #0                                                            ; 208e: a0 00       ..
loop_c2090:
    lda table,y                                                       ; 2090: b9 9f 20    ..
    cmp key                                                           ; 2093: c5 72       .r
    bcc return_1                                                      ; 2095: 90 07       ..
    beq return_1                                                      ; 2097: f0 05       ..
    iny                                                               ; 2099: c8          .
    cpy #9                                                            ; 209a: c0 09       ..
    bne loop_c2090                                                    ; 209c: d0 f2       ..
return_1:
    rts                                                               ; 209e: 60          `

; A table of 9 bytes, indexed by X (0 to 7) and Y (0 to 8), read at $2002, $2010, $205b and 3 other places
table:
l20a0 = table+1
    .byte 1, 2, 3, 4, 5, 6, 7, 8, 9                                   ; 209f: 01 02 03... ...
l20a8:
    .byte $0a, $0b, $0c                                               ; 20a8: 0a 0b 0c    ...
text:
    .byte "Hello, World"                                              ; 20ab: 48 65 6c... Hel
    .byte 0                                                           ; 20b7: 00          .
pydis_end:


; Automatically generated labels:
;     c200e
;     c201a
;     c2029
;     c203c
;     c204d
;     c2065
;     c2075
;     c208e
;     l20a0
;     l20a8
;     loop_c2002
;     loop_c2010
;     loop_c201c
;     loop_c202d
;     loop_c203e
;     loop_c2051
;     loop_c2059
;     loop_c2067
;     loop_c2079
;     loop_c2082
;     loop_c2090
;     return_1

; Stats:
;
;     Total size (Code + Data) = 184 bytes
;     Code                     = 159 bytes (86%)
;     Data                     = 25 bytes (14%)
;
;     Number of instructions   = 82
;     Number of data bytes     = 13 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 12 bytes
;     Number of strings        = 1

