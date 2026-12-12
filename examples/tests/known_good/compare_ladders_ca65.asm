; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
result  = $0070
flag    = $0071

    .org $2000

pydis_start:
start:
    jsr long_branches                                                 ; 2000: 20 0d 20     .
    jsr ladder                                                        ; 2003: 20 22 20     "
    jsr runs_on                                                       ; 2006: 20 44 20     D
    jsr comes_in                                                      ; 2009: 20 5b 20     [
    rts                                                               ; 200c: 60          `

long_branches:
    ; On Entry:
    ;     result is an input
    lda result                                                        ; 200d: a5 70       .p
    ; If A is $30 go to thirty, if $32 go to thirty_two, if $34 go to thirty_four,
    ; otherwise go to return_1
    cmp #$30 ; '0'                                                    ; 200f: c9 30       .0
    beq thirty                                                        ; 2011: f0 5b       .[
    cmp #$32 ; '2'                                                    ; 2013: c9 32       .2
    bne c201a                                                         ; 2015: d0 03       ..
    jmp thirty_two                                                    ; 2017: 4c 73 20    Ls

c201a:
    cmp #$34 ; '4'                                                    ; 201a: c9 34       .4
    bne return_1                                                      ; 201c: d0 03       ..
    jmp thirty_four                                                   ; 201e: 4c 78 20    Lx

return_1:
    rts                                                               ; 2021: 60          `

ladder:
    ; On Entry:
    ;     result is an input
    ldx result                                                        ; 2022: a6 70       .p
    ; If X is 1 go to c2028, if 2 go to c2031, if 3 go to c203a, otherwise go to c203f
    cpx #1                                                            ; 2024: e0 01       ..
    bne c202d                                                         ; 2026: d0 05       ..
c2028:
    lda #$15                                                          ; 2028: a9 15       ..
    jmp c2041                                                         ; 202a: 4c 41 20    LA

c202d:
    cpx #2                                                            ; 202d: e0 02       ..
    bne c2036                                                         ; 202f: d0 05       ..
c2031:
    lda #$2a ; '*'                                                    ; 2031: a9 2a       .*
    jmp c2041                                                         ; 2033: 4c 41 20    LA

c2036:
    cpx #3                                                            ; 2036: e0 03       ..
    bne c203f                                                         ; 2038: d0 05       ..
c203a:
    lda #0                                                            ; 203a: a9 00       ..
    sta flag                                                          ; 203c: 85 71       .q
    rts                                                               ; 203e: 60          `

c203f:
    lda #$3f ; '?'                                                    ; 203f: a9 3f       .?
c2041:
    sta result                                                        ; 2041: 85 70       .p
    rts                                                               ; 2043: 60          `

runs_on:
    ; On Entry:
    ;     flag and result are inputs
    lda result                                                        ; 2044: a5 70       .p
    cmp #1                                                            ; 2046: c9 01       ..
    bne c204c                                                         ; 2048: d0 02       ..
    inc flag                                                          ; 204a: e6 71       .q
c204c:
    cmp #2                                                            ; 204c: c9 02       ..
    bne c2053                                                         ; 204e: d0 03       ..
    jmp thirty                                                        ; 2050: 4c 6e 20    Ln

c2053:
    cmp #3                                                            ; 2053: c9 03       ..
    bne return_2                                                      ; 2055: d0 03       ..
    jmp thirty                                                        ; 2057: 4c 6e 20    Ln

return_2:
    rts                                                               ; 205a: 60          `

comes_in:
    ; On Entry:
    ;     result is an input
    lda result                                                        ; 205b: a5 70       .p
    beq c2066                                                         ; 205d: f0 07       ..
    cmp #1                                                            ; 205f: c9 01       ..
    bne c2066                                                         ; 2061: d0 03       ..
    jmp thirty                                                        ; 2063: 4c 6e 20    Ln

c2066:
    cmp #2                                                            ; 2066: c9 02       ..
    bne return_3                                                      ; 2068: d0 03       ..
    jmp thirty                                                        ; 206a: 4c 6e 20    Ln

return_3:
    rts                                                               ; 206d: 60          `

thirty:
    lda #1                                                            ; 206e: a9 01       ..
    sta flag                                                          ; 2070: 85 71       .q
    rts                                                               ; 2072: 60          `

thirty_two:
    lda #2                                                            ; 2073: a9 02       ..
    sta flag                                                          ; 2075: 85 71       .q
    rts                                                               ; 2077: 60          `

thirty_four:
    lda #3                                                            ; 2078: a9 03       ..
    sta flag                                                          ; 207a: 85 71       .q
    rts                                                               ; 207c: 60          `

pydis_end:


; Automatically generated labels:
;     c201a
;     c2028
;     c202d
;     c2031
;     c2036
;     c203a
;     c203f
;     c2041
;     c204c
;     c2053
;     c2066
;     return_1
;     return_2
;     return_3

; Stats:
;
;     Total size (Code + Data) = 125 bytes
;     Code                     = 125 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 61
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

