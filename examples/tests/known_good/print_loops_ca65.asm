; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
l0070   = $0070
l0071   = $0071
l0072   = $0072

; MOS entry points ($ffb3-$fff9)
OSASCI  = $ffe3
OSWRCH  = $ffee

    .org $2000

pydis_start:
start:
    jsr sub_c203b                                                     ; 2000: 20 3b 20     ;
    jsr sub_c2049                                                     ; 2003: 20 49 20     I
    jsr sub_c2055                                                     ; 2006: 20 55 20     U
    jsr sub_c2060                                                     ; 2009: 20 60 20     `
    jsr sub_c2070                                                     ; 200c: 20 70 20     p
    jsr sub_c2082                                                     ; 200f: 20 82 20     .
    jsr sub_c2090                                                     ; 2012: 20 90 20     .
    ldx #2                                                            ; 2015: a2 02       ..
    ldy #$21 ; '!'                                                    ; 2017: a0 21       .!
    ; Print "First"
    jsr sub_c20a5                                                     ; 2019: 20 a5 20     .
    ldx #8                                                            ; 201c: a2 08       ..
    ldy #$21 ; '!'                                                    ; 201e: a0 21       .!
    ; Print "Second"
    jsr sub_c20a5                                                     ; 2020: 20 a5 20     .
    jsr sub_c20d1                                                     ; 2023: 20 d1 20     .
    jsr sub_c20d1                                                     ; 2026: 20 d1 20     .
    jsr sub_c20b6                                                     ; 2029: 20 b6 20     .
    ldx #$15                                                          ; 202c: a2 15       ..
    ldy #$21 ; '!'                                                    ; 202e: a0 21       .!
    ; MOVE 257,?
    jsr sub_c20bc                                                     ; 2030: 20 bc 20     .
    ldx #$1c                                                          ; 2033: a2 1c       ..
    ldy #$21 ; '!'                                                    ; 2035: a0 21       .!
    ; Print "_", 40 times
    jsr sub_c20a5                                                     ; 2037: 20 a5 20     .
    rts                                                               ; 203a: 60          `

; $203b referenced 1 time by $2000
sub_c203b:
    ldx #0                                                            ; 203b: a2 00       ..
    ; Print "Hello\n"
    ; Print "World"
; $203d referenced 1 time by $2046
loop_c203d:
    lda l20df,x                                                       ; 203d: bd df 20    ..
    beq return_1                                                      ; 2040: f0 06       ..
    jsr OSASCI                                                        ; 2042: 20 e3 ff     .. ; Write character A
    inx                                                               ; 2045: e8          .
    bne loop_c203d                                                    ; 2046: d0 f5       ..
; $2048 referenced 1 time by $2040
return_1:
    rts                                                               ; 2048: 60          `

; $2049 referenced 1 time by $2003
sub_c2049:
    ldx #8                                                            ; 2049: a2 08       ..
    ; Position text cursor at (33,17)
    ; Print "ENERGY"
    ; (read from the table last byte first)
; $204b referenced 1 time by $2052
loop_c204b:
    lda l20eb,x                                                       ; 204b: bd eb 20    ..
    jsr OSWRCH                                                        ; 204e: 20 ee ff     .. ; Write character A
    dex                                                               ; 2051: ca          .
    bpl loop_c204b                                                    ; 2052: 10 f7       ..
    rts                                                               ; 2054: 60          `

; $2055 referenced 1 time by $2006
sub_c2055:
    ldx #$0a                                                          ; 2055: a2 0a       ..
    lda #$20 ; ' '                                                    ; 2057: a9 20       .
    ; Print 10 spaces
; $2059 referenced 1 time by $205d
loop_c2059:
    jsr OSWRCH                                                        ; 2059: 20 ee ff     .. ; Write character 32
    dex                                                               ; 205c: ca          .
    bne loop_c2059                                                    ; 205d: d0 fa       ..
    rts                                                               ; 205f: 60          `

; $2060 referenced 1 time by $2009
sub_c2060:
    ldy #3                                                            ; 2060: a0 03       ..
    ; Print "<>", 3 times
; $2062 referenced 1 time by $206d
loop_c2062:
    ; Print "<>"
    lda #$3c ; '<'                                                    ; 2062: a9 3c       .<
    jsr OSWRCH                                                        ; 2064: 20 ee ff     .. ; Write character 60
    lda #$3e ; '>'                                                    ; 2067: a9 3e       .>
    jsr OSWRCH                                                        ; 2069: 20 ee ff     .. ; Write character 62
    dey                                                               ; 206c: 88          .
    bne loop_c2062                                                    ; 206d: d0 f3       ..
    rts                                                               ; 206f: 60          `

; $2070 referenced 1 time by $200c
sub_c2070:
    ldy #0                                                            ; 2070: a0 00       ..
    ; Print "Don"
; $2072 referenced 1 time by $207b
loop_c2072:
    lda l20f4,y                                                       ; 2072: b9 f4 20    ..
    bmi c207d                                                         ; 2075: 30 06       0.
    jsr OSWRCH                                                        ; 2077: 20 ee ff     .. ; Write character A
    iny                                                               ; 207a: c8          .
    bne loop_c2072                                                    ; 207b: d0 f5       ..
; $207d referenced 1 time by $2075
c207d:
    and #$7f                                                          ; 207d: 29 7f       ).
    jmp OSWRCH                                                        ; 207f: 4c ee ff    L.. ; Write character A

; $2082 referenced 1 time by $200f
sub_c2082:
    ; print message
    ldx #0                                                            ; 2082: a2 00       ..
; $2084 referenced 1 time by $208d
loop_c2084:
    lda l20f8,x                                                       ; 2084: bd f8 20    ..
    jsr OSWRCH                                                        ; 2087: 20 ee ff     .. ; Write character A
    inx                                                               ; 208a: e8          .
    cpx #2                                                            ; 208b: e0 02       ..
    bne loop_c2084                                                    ; 208d: d0 f5       ..
    rts                                                               ; 208f: 60          `

; $2090 referenced 1 time by $2012
sub_c2090:
    lda #$fa                                                          ; 2090: a9 fa       ..
    sta l0070                                                         ; 2092: 85 70       .p
    lda #$20 ; ' '                                                    ; 2094: a9 20       .
    sta l0071                                                         ; 2096: 85 71       .q
    ldy #0                                                            ; 2098: a0 00       ..
    ; Print "Pointer"
; $209a referenced 1 time by $20a2
loop_c209a:
    lda (l0070),y                                                     ; 209a: b1 70       .p
    beq return_2                                                      ; 209c: f0 06       ..
    jsr OSWRCH                                                        ; 209e: 20 ee ff     .. ; Write character A
    iny                                                               ; 20a1: c8          .
    bne loop_c209a                                                    ; 20a2: d0 f6       ..
; $20a4 referenced 1 time by $209c
return_2:
    rts                                                               ; 20a4: 60          `

; $20a5 referenced 3 times by $2019, $2020, $2037
sub_c20a5:
    ; On Entry:
    ;     X: 2, 8 or $1c
    ;     Y: $21
    stx l0070                                                         ; 20a5: 86 70       .p
    sty l0071                                                         ; 20a7: 84 71       .q  ; Y=$21
    ; print message
    ldy #0                                                            ; 20a9: a0 00       ..
; $20ab referenced 1 time by $20b3
loop_c20ab:
    lda (l0070),y                                                     ; 20ab: b1 70       .p
    beq return_3                                                      ; 20ad: f0 06       ..
    jsr OSWRCH                                                        ; 20af: 20 ee ff     .. ; Write character A
    iny                                                               ; 20b2: c8          .
    bne loop_c20ab                                                    ; 20b3: d0 f6       ..
; $20b5 referenced 1 time by $20ad
return_3:
    rts                                                               ; 20b5: 60          `

; $20b6 referenced 1 time by $2029
sub_c20b6:
    lda #5                                                            ; 20b6: a9 05       ..
    sta l211a                                                         ; 20b8: 8d 1a 21    ..!
    rts                                                               ; 20bb: 60          `

; $20bc referenced 1 time by $2030
sub_c20bc:
    ; On Entry:
    ;     X: $15
    ;     Y: $21
    stx l0070                                                         ; 20bc: 86 70       .p  ; X=$15
    sty l0071                                                         ; 20be: 84 71       .q  ; Y=$21
    ldy #0                                                            ; 20c0: a0 00       ..
    lda (l0070),y                                                     ; 20c2: b1 70       .p
    sta l0072                                                         ; 20c4: 85 72       .r
; $20c6 referenced 1 time by $20ce
loop_c20c6:
    iny                                                               ; 20c6: c8          .
    lda (l0070),y                                                     ; 20c7: b1 70       .p
    jsr OSWRCH                                                        ; 20c9: 20 ee ff     .. ; Write character A
    cpy l0072                                                         ; 20cc: c4 72       .r
    bne loop_c20c6                                                    ; 20ce: d0 f6       ..
    rts                                                               ; 20d0: 60          `

; $20d1 referenced 2 times by $2023, $2026
sub_c20d1:
    ldx #0                                                            ; 20d1: a2 00       ..
    ; Print "Fixed"
; $20d3 referenced 1 time by $20dc
loop_c20d3:
    lda l210f,x                                                       ; 20d3: bd 0f 21    ..!
    beq return_4                                                      ; 20d6: f0 06       ..
    jsr OSWRCH                                                        ; 20d8: 20 ee ff     .. ; Write character A
    inx                                                               ; 20db: e8          .
    bne loop_c20d3                                                    ; 20dc: d0 f5       ..
; $20de referenced 1 time by $20d6
return_4:
    rts                                                               ; 20de: 60          `

; $20df referenced 1 time by $203d
l20df:
    .byte "Hello"                                                     ; 20df: 48 65 6c... Hel
    .byte $0d                                                         ; 20e4: 0d          .
    .byte "World"                                                     ; 20e5: 57 6f 72... Wor
    .byte 0                                                           ; 20ea: 00          .
; A table of 9 bytes, indexed by X (0 to 8), read at $204b
; $20eb referenced 1 time by $204b
l20eb:
    .byte "YGRENE"                                                    ; 20eb: 59 47 52... YGR
    .byte $11, $21, $1f                                               ; 20f1: 11 21 1f    .!.
; $20f4 referenced 1 time by $2072
l20f4:
    .byte "Don"                                                       ; 20f4: 44 6f 6e    Don
    .byte $e5                                                         ; 20f7: e5          .
; A table of 2 bytes, indexed by X (0 or 1), read at $2084
; $20f8 referenced 1 time by $2084
l20f8:
    .byte $41, $16                                                    ; 20f8: 41 16       A.
    .byte "Pointer"                                                   ; 20fa: 50 6f 69... Poi
    .byte 0                                                           ; 2101: 00          .
    .byte "First"                                                     ; 2102: 46 69 72... Fir
    .byte 0                                                           ; 2107: 00          .
    .byte "Second"                                                    ; 2108: 53 65 63... Sec
    .byte 0                                                           ; 210e: 00          .
; $210f referenced 1 time by $20d3
l210f:
    .byte "Fixed"                                                     ; 210f: 46 69 78... Fix
    .byte 0, 6, $19, 4, 1, 1                                          ; 2114: 00 06 19... ...
; $211a referenced 1 time by $20b8
l211a:
    .byte 1, 1                                                        ; 211a: 01 01       ..
    .byte "________________________________________"                  ; 211c: 5f 5f 5f... ___
    .byte 0                                                           ; 2144: 00          .
pydis_end:


; Label references by decreasing frequency:
;     OSWRCH:      11
;     l0070:        7
;     l0071:        3
;     sub_c20a5:    3
;     l0072:        2
;     sub_c20d1:    2
;     OSASCI:       1
;     c207d:        1
;     l20df:        1
;     l20eb:        1
;     l20f4:        1
;     l20f8:        1
;     l210f:        1
;     l211a:        1
;     loop_c203d:   1
;     loop_c204b:   1
;     loop_c2059:   1
;     loop_c2062:   1
;     loop_c2072:   1
;     loop_c2084:   1
;     loop_c209a:   1
;     loop_c20ab:   1
;     loop_c20c6:   1
;     loop_c20d3:   1
;     return_1:     1
;     return_2:     1
;     return_3:     1
;     return_4:     1
;     sub_c203b:    1
;     sub_c2049:    1
;     sub_c2055:    1
;     sub_c2060:    1
;     sub_c2070:    1
;     sub_c2082:    1
;     sub_c2090:    1
;     sub_c20b6:    1
;     sub_c20bc:    1

; Automatically generated labels:
;     c207d
;     l0070
;     l0071
;     l0072
;     l20df
;     l20eb
;     l20f4
;     l20f8
;     l210f
;     l211a
;     loop_c203d
;     loop_c204b
;     loop_c2059
;     loop_c2062
;     loop_c2072
;     loop_c2084
;     loop_c209a
;     loop_c20ab
;     loop_c20c6
;     loop_c20d3
;     return_1
;     return_2
;     return_3
;     return_4
;     sub_c203b
;     sub_c2049
;     sub_c2055
;     sub_c2060
;     sub_c2070
;     sub_c2082
;     sub_c2090
;     sub_c20a5
;     sub_c20b6
;     sub_c20bc
;     sub_c20d1

; Stats:
;
;     Total size (Code + Data) = 325 bytes
;     Code                     = 223 bytes (69%)
;     Data                     = 102 bytes (31%)
;
;     Number of instructions   = 106
;     Number of data bytes     = 20 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 82 bytes
;     Number of strings        = 9

