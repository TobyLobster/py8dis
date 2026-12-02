; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; MOS entry points ($ffb3-$fff9)
OSASCI  = $ffe3
OSWRCH  = $ffee

    .org $2000

pydis_start:
start:
    jsr sub_c2013                                                     ; 2000: 20 13 20     .
    jsr sub_c2021                                                     ; 2003: 20 21 20     !
    jsr sub_c202d                                                     ; 2006: 20 2d 20     -
    jsr sub_c2038                                                     ; 2009: 20 38 20     8
    jsr sub_c2048                                                     ; 200c: 20 48 20     H
    jsr sub_c205a                                                     ; 200f: 20 5a 20     Z
    rts                                                               ; 2012: 60          `

; $2013 referenced 1 time by $2000
sub_c2013:
    ldx #0                                                            ; 2013: a2 00       ..
    ; Print "Hello\n"
    ; Print "World"
; $2015 referenced 1 time by $201e
loop_c2015:
    lda l2068,x                                                       ; 2015: bd 68 20    .h
    beq return_1                                                      ; 2018: f0 06       ..
    jsr OSASCI                                                        ; 201a: 20 e3 ff     .. ; Write character A
    inx                                                               ; 201d: e8          .
    bne loop_c2015                                                    ; 201e: d0 f5       ..
; $2020 referenced 1 time by $2018
return_1:
    rts                                                               ; 2020: 60          `

; $2021 referenced 1 time by $2003
sub_c2021:
    ldx #8                                                            ; 2021: a2 08       ..
    ; Position text cursor at (33,17)
    ; Print "ENERGY"
    ; (read from the table last byte first)
; $2023 referenced 1 time by $202a
loop_c2023:
    lda l2074,x                                                       ; 2023: bd 74 20    .t
    jsr OSWRCH                                                        ; 2026: 20 ee ff     .. ; Write character A
    dex                                                               ; 2029: ca          .
    bpl loop_c2023                                                    ; 202a: 10 f7       ..
    rts                                                               ; 202c: 60          `

; $202d referenced 1 time by $2006
sub_c202d:
    ldx #$0a                                                          ; 202d: a2 0a       ..
    lda #$20 ; ' '                                                    ; 202f: a9 20       .
    ; Print 10 spaces
; $2031 referenced 1 time by $2035
loop_c2031:
    jsr OSWRCH                                                        ; 2031: 20 ee ff     .. ; Write character 32
    dex                                                               ; 2034: ca          .
    bne loop_c2031                                                    ; 2035: d0 fa       ..
    rts                                                               ; 2037: 60          `

; $2038 referenced 1 time by $2009
sub_c2038:
    ldy #3                                                            ; 2038: a0 03       ..
    ; Print "<>", 3 times
; $203a referenced 1 time by $2045
loop_c203a:
    ; Print "<>"
    lda #$3c ; '<'                                                    ; 203a: a9 3c       .<
    jsr OSWRCH                                                        ; 203c: 20 ee ff     .. ; Write character 60
    lda #$3e ; '>'                                                    ; 203f: a9 3e       .>
    jsr OSWRCH                                                        ; 2041: 20 ee ff     .. ; Write character 62
    dey                                                               ; 2044: 88          .
    bne loop_c203a                                                    ; 2045: d0 f3       ..
    rts                                                               ; 2047: 60          `

; $2048 referenced 1 time by $200c
sub_c2048:
    ldy #0                                                            ; 2048: a0 00       ..
    ; Print "Don"
; $204a referenced 1 time by $2053
loop_c204a:
    lda l207d,y                                                       ; 204a: b9 7d 20    .}
    bmi c2055                                                         ; 204d: 30 06       0.
    jsr OSWRCH                                                        ; 204f: 20 ee ff     .. ; Write character A
    iny                                                               ; 2052: c8          .
    bne loop_c204a                                                    ; 2053: d0 f5       ..
; $2055 referenced 1 time by $204d
c2055:
    and #$7f                                                          ; 2055: 29 7f       ).
    jmp OSWRCH                                                        ; 2057: 4c ee ff    L.. ; Write character A

; $205a referenced 1 time by $200f
sub_c205a:
    ; print message
    ldx #0                                                            ; 205a: a2 00       ..
; $205c referenced 1 time by $2065
loop_c205c:
    lda l2081,x                                                       ; 205c: bd 81 20    ..
    jsr OSWRCH                                                        ; 205f: 20 ee ff     .. ; Write character A
    inx                                                               ; 2062: e8          .
    cpx #2                                                            ; 2063: e0 02       ..
    bne loop_c205c                                                    ; 2065: d0 f5       ..
    rts                                                               ; 2067: 60          `

; $2068 referenced 1 time by $2015
l2068:
    .byte "Hello"                                                     ; 2068: 48 65 6c... Hel
    .byte $0d                                                         ; 206d: 0d          .
    .byte "World"                                                     ; 206e: 57 6f 72... Wor
    .byte 0                                                           ; 2073: 00          .
; A table of 9 bytes, indexed by X (0 to 8), read at $2023
; $2074 referenced 1 time by $2023
l2074:
    .byte "YGRENE"                                                    ; 2074: 59 47 52... YGR
    .byte $11, $21, $1f                                               ; 207a: 11 21 1f    .!.
; $207d referenced 1 time by $204a
l207d:
    .byte "Don"                                                       ; 207d: 44 6f 6e    Don
    .byte $e5                                                         ; 2080: e5          .
; A table of 2 bytes, indexed by X (0 or 1), read at $205c
; $2081 referenced 1 time by $205c
l2081:
    .byte $41, $16                                                    ; 2081: 41 16       A.
pydis_end:


; Label references by decreasing frequency:
;     OSWRCH:       7
;     OSASCI:       1
;     c2055:        1
;     l2068:        1
;     l2074:        1
;     l207d:        1
;     l2081:        1
;     loop_c2015:   1
;     loop_c2023:   1
;     loop_c2031:   1
;     loop_c203a:   1
;     loop_c204a:   1
;     loop_c205c:   1
;     return_1:     1
;     sub_c2013:    1
;     sub_c2021:    1
;     sub_c202d:    1
;     sub_c2038:    1
;     sub_c2048:    1
;     sub_c205a:    1

; Automatically generated labels:
;     c2055
;     l2068
;     l2074
;     l207d
;     l2081
;     loop_c2015
;     loop_c2023
;     loop_c2031
;     loop_c203a
;     loop_c204a
;     loop_c205c
;     return_1
;     sub_c2013
;     sub_c2021
;     sub_c202d
;     sub_c2038
;     sub_c2048
;     sub_c205a

; Stats:
;
;     Total size (Code + Data) = 131 bytes
;     Code                     = 104 bytes (79%)
;     Data                     = 27 bytes (21%)
;
;     Number of instructions   = 49
;     Number of data bytes     = 8 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 19 bytes
;     Number of strings        = 4

