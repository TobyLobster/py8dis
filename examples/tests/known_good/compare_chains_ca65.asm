; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Constants
buffer_keyboard     = 0
osbyte_read_buffer  = 145
three               = 3

; Memory locations

; Zero page ($0000-$00ff)
state   = $0070

; MOS entry points ($ffb3-$fff9)
OSRDCH  = $ffe0
OSBYTE  = $fff4

    .org $2000

pydis_start:
start:
    lda state                                                         ; 2000: a5 70       .p
    ; If A is 2 go to two, if $0d go to thirteen, if $1a go to twenty_six, if $52 go to
    ; eighty_two, otherwise go to other
    cmp #2                                                            ; 2002: c9 02       ..
    beq two                                                           ; 2004: f0 42       .B
    cmp #$0d                                                          ; 2006: c9 0d       ..
    beq thirteen                                                      ; 2008: f0 3f       .?
    cmp #$1a                                                          ; 200a: c9 1a       ..
    beq twenty_six                                                    ; 200c: f0 3c       .<
    cmp #$52                                                          ; 200e: c9 52       .R
    bne other                                                         ; 2010: d0 3a       .:
    jmp eighty_two                                                    ; 2012: 4c 4b 20    LK

odd_test:
    lda state                                                         ; 2015: a5 70       .p
    ; If A is 1, 3 or 5 go to odd, otherwise go to even
    cmp #1                                                            ; 2017: c9 01       ..
    beq odd                                                           ; 2019: f0 08       ..
    cmp #3                                                            ; 201b: c9 03       ..
    beq odd                                                           ; 201d: f0 04       ..
    cmp #5                                                            ; 201f: c9 05       ..
    bne even                                                          ; 2021: d0 02       ..
odd:
    inc state                                                         ; 2023: e6 70       .p
even:
    lda state                                                         ; 2025: a5 70       .p
    ; If A is 7 go to two, if 8 or 9 go to thirteen, otherwise go to other
    cmp #7                                                            ; 2027: c9 07       ..
    beq two                                                           ; 2029: f0 1d       ..
    cmp #8                                                            ; 202b: c9 08       ..
    beq thirteen                                                      ; 202d: f0 1a       ..
    cmp #9                                                            ; 202f: c9 09       ..
    beq thirteen                                                      ; 2031: f0 16       ..
    jmp other                                                         ; 2033: 4c 4c 20    LL

four:
    ldx state                                                         ; 2036: a6 70       .p
    ; If X is $10 or $11 go to two, if $12 go to thirteen
    cpx #$10                                                          ; 2038: e0 10       ..
    beq two                                                           ; 203a: f0 0c       ..
    cpx #$11                                                          ; 203c: e0 11       ..
    beq two                                                           ; 203e: f0 08       ..
    cpx #$12                                                          ; 2040: e0 12       ..
    beq thirteen                                                      ; 2042: f0 05       ..
    inx                                                               ; 2044: e8          .
    jmp case5                                                         ; 2045: 4c 4d 20    LM

two:
    rts                                                               ; 2048: 60          `

thirteen:
    rts                                                               ; 2049: 60          `

twenty_six:
    rts                                                               ; 204a: 60          `

eighty_two:
    rts                                                               ; 204b: 60          `

other:
    rts                                                               ; 204c: 60          `

case5:
    jsr OSRDCH                                                        ; 204d: 20 e0 ff     .. ; Read a character from the current input stream
    and #$df                                                          ; 2050: 29 df       ).
    ; If A is 'Y' go to two, if 'N' go to thirteen, if RETURN go to twenty_six
    cmp #$59                                                          ; 2052: c9 59       .Y
    beq two                                                           ; 2054: f0 f2       ..
    cmp #$4e                                                          ; 2056: c9 4e       .N
    beq thirteen                                                      ; 2058: f0 ef       ..
    cmp #$0d                                                          ; 205a: c9 0d       ..
    beq twenty_six                                                    ; 205c: f0 ec       ..
    lda #osbyte_read_buffer                                           ; 205e: a9 91       ..
    ldx #buffer_keyboard                                              ; 2060: a2 00       ..  ; X=buffer number
    jsr OSBYTE                                                        ; 2062: 20 f4 ff     .. ; Get character from keyboard buffer (C is set if the buffer is empty, otherwise Y=extracted character)
    tya                                                               ; 2065: 98          .   ; Y is the character extracted from the buffer
    ; If A is 'Q' go to two, if SPACE go to thirteen, if '£' go to twenty_six
    cmp #$51                                                          ; 2066: c9 51       .Q
    beq two                                                           ; 2068: f0 de       ..
    cmp #$20                                                          ; 206a: c9 20       .
    beq thirteen                                                      ; 206c: f0 db       ..
    cmp #$60                                                          ; 206e: c9 60       .`
    beq twenty_six                                                    ; 2070: f0 d8       ..
    lda state                                                         ; 2072: a5 70       .p
    ; If A is three go to two, if 4 go to thirteen
    cmp #three                                                        ; 2074: c9 03       ..
    beq two                                                           ; 2076: f0 d0       ..
    cmp #4                                                            ; 2078: c9 04       ..
    beq thirteen                                                      ; 207a: f0 cd       ..
    cmp #three                                                        ; 207c: c9 03       ..
    beq twenty_six                                                    ; 207e: f0 ca       ..
    lda state                                                         ; 2080: a5 70       .p
    cmp #1                                                            ; 2082: c9 01       ..
    beq two                                                           ; 2084: f0 c2       ..
    cmp #2                                                            ; 2086: c9 02       ..
    beq thirteen                                                      ; 2088: f0 bf       ..
    lda state                                                         ; 208a: a5 70       .p
    cmp #1                                                            ; 208c: c9 01       ..
    beq two                                                           ; 208e: f0 b8       ..
loop_c2090:
    cmp #2                                                            ; 2090: c9 02       ..
    beq thirteen                                                      ; 2092: f0 b5       ..
    cmp #3                                                            ; 2094: c9 03       ..
    beq twenty_six                                                    ; 2096: f0 b2       ..
    jmp loop_c2090                                                    ; 2098: 4c 90 20    L.

    .byte $60                                                         ; 209b: 60          `
pydis_end:


; Automatically generated labels:
;     loop_c2090

; Stats:
;
;     Total size (Code + Data) = 156 bytes
;     Code                     = 155 bytes (99%)
;     Data                     = 1 bytes (1%)
;
;     Number of instructions   = 78
;     Number of data bytes     = 1 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

