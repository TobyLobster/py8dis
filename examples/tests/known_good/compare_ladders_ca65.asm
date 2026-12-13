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
    jsr long_branches                                                 ; 2000: 20 13 20     .
    jsr ladder                                                        ; 2003: 20 28 20     (
    jsr runs_on                                                       ; 2006: 20 4a 20     J
    jsr comes_in                                                      ; 2009: 20 61 20     a
    jsr value_ladder                                                  ; 200c: 20 83 20     .
    jsr chosen_values                                                 ; 200f: 20 a5 20     .
    rts                                                               ; 2012: 60          `

long_branches:
    ; On Entry:
    ;     result is an input
    lda result                                                        ; 2013: a5 70       .p
    ; If A is $30 go to thirty, if $32 go to thirty_two, if $34 go to thirty_four,
    ; otherwise go to return_1
    cmp #$30 ; '0'                                                    ; 2015: c9 30       .0
    beq thirty                                                        ; 2017: f0 5b       .[
    cmp #$32 ; '2'                                                    ; 2019: c9 32       .2
    bne c2020                                                         ; 201b: d0 03       ..
    jmp thirty_two                                                    ; 201d: 4c 79 20    Ly

c2020:
    cmp #$34 ; '4'                                                    ; 2020: c9 34       .4
    bne return_1                                                      ; 2022: d0 03       ..
    jmp thirty_four                                                   ; 2024: 4c 7e 20    L~

return_1:
    rts                                                               ; 2027: 60          `

ladder:
    ; On Entry:
    ;     result is an input
    ldx result                                                        ; 2028: a6 70       .p
    ; If X is 1 go to c202e, if 2 go to c2037, if 3 go to c2040, otherwise go to c2045
    cpx #1                                                            ; 202a: e0 01       ..
    bne c2033                                                         ; 202c: d0 05       ..
c202e:
    lda #$15                                                          ; 202e: a9 15       ..
    jmp c2047                                                         ; 2030: 4c 47 20    LG

c2033:
    cpx #2                                                            ; 2033: e0 02       ..
    bne c203c                                                         ; 2035: d0 05       ..
c2037:
    lda #$2a ; '*'                                                    ; 2037: a9 2a       .*
    jmp c2047                                                         ; 2039: 4c 47 20    LG

c203c:
    cpx #3                                                            ; 203c: e0 03       ..
    bne c2045                                                         ; 203e: d0 05       ..
c2040:
    lda #0                                                            ; 2040: a9 00       ..
    sta flag                                                          ; 2042: 85 71       .q
    rts                                                               ; 2044: 60          `

c2045:
    lda #$3f ; '?'                                                    ; 2045: a9 3f       .?
c2047:
    sta result                                                        ; 2047: 85 70       .p
    rts                                                               ; 2049: 60          `

runs_on:
    ; On Entry:
    ;     flag and result are inputs
    lda result                                                        ; 204a: a5 70       .p
    cmp #1                                                            ; 204c: c9 01       ..
    bne c2052                                                         ; 204e: d0 02       ..
    inc flag                                                          ; 2050: e6 71       .q
c2052:
    cmp #2                                                            ; 2052: c9 02       ..
    bne c2059                                                         ; 2054: d0 03       ..
    jmp thirty                                                        ; 2056: 4c 74 20    Lt

c2059:
    cmp #3                                                            ; 2059: c9 03       ..
    bne return_2                                                      ; 205b: d0 03       ..
    jmp thirty                                                        ; 205d: 4c 74 20    Lt

return_2:
    rts                                                               ; 2060: 60          `

comes_in:
    ; On Entry:
    ;     result is an input
    lda result                                                        ; 2061: a5 70       .p
    beq c206c                                                         ; 2063: f0 07       ..
    cmp #1                                                            ; 2065: c9 01       ..
    bne c206c                                                         ; 2067: d0 03       ..
    jmp thirty                                                        ; 2069: 4c 74 20    Lt

c206c:
    cmp #2                                                            ; 206c: c9 02       ..
    bne return_3                                                      ; 206e: d0 03       ..
    jmp thirty                                                        ; 2070: 4c 74 20    Lt

return_3:
    rts                                                               ; 2073: 60          `

thirty:
    lda #1                                                            ; 2074: a9 01       ..
    sta flag                                                          ; 2076: 85 71       .q
    rts                                                               ; 2078: 60          `

thirty_two:
    lda #2                                                            ; 2079: a9 02       ..
    sta flag                                                          ; 207b: 85 71       .q
    rts                                                               ; 207d: 60          `

thirty_four:
    lda #3                                                            ; 207e: a9 03       ..
    sta flag                                                          ; 2080: 85 71       .q
    rts                                                               ; 2082: 60          `

value_ladder:
    ; On Entry:
    ;     result is an input
    ldx result                                                        ; 2083: a6 70       .p
    ; Set A to $15 if X is 1, $2a if 2 or 3, $3f otherwise, then go to store_it
    cpx #1                                                            ; 2085: e0 01       ..
    bne c208e                                                         ; 2087: d0 05       ..
    lda #$15                                                          ; 2089: a9 15       ..
    jmp store_it                                                      ; 208b: 4c a2 20    L.

c208e:
    cpx #2                                                            ; 208e: e0 02       ..
    bne c2097                                                         ; 2090: d0 05       ..
    lda #$2a ; '*'                                                    ; 2092: a9 2a       .*
    jmp store_it                                                      ; 2094: 4c a2 20    L.

c2097:
    cpx #3                                                            ; 2097: e0 03       ..
    bne c20a0                                                         ; 2099: d0 05       ..
    lda #$2a ; '*'                                                    ; 209b: a9 2a       .*
    jmp store_it                                                      ; 209d: 4c a2 20    L.

c20a0:
    lda #$3f ; '?'                                                    ; 20a0: a9 3f       .?
store_it:
    sta result                                                        ; 20a2: 85 70       .p
    rts                                                               ; 20a4: 60          `

chosen_values:
    ; On Entry:
    ;     result: $15, $2a or $3f
    lda result                                                        ; 20a5: a5 70       .p
    ; Set flag to 1 if A is $30, 2 if $31 or $32, 0 otherwise, then return
    cmp #$30 ; '0'                                                    ; 20a7: c9 30       .0
    beq c20b8                                                         ; 20a9: f0 0d       ..
    cmp #$31 ; '1'                                                    ; 20ab: c9 31       .1
    beq c20bd                                                         ; 20ad: f0 0e       ..
    cmp #$32 ; '2'                                                    ; 20af: c9 32       .2
    beq c20bd                                                         ; 20b1: f0 0a       ..
    lda #0                                                            ; 20b3: a9 00       ..
    sta flag                                                          ; 20b5: 85 71       .q
    rts                                                               ; 20b7: 60          `

c20b8:
    lda #1                                                            ; 20b8: a9 01       ..
    sta flag                                                          ; 20ba: 85 71       .q
    rts                                                               ; 20bc: 60          `

c20bd:
    lda #2                                                            ; 20bd: a9 02       ..
    sta flag                                                          ; 20bf: 85 71       .q
    rts                                                               ; 20c1: 60          `

pydis_end:


; Automatically generated labels:
;     c2020
;     c202e
;     c2033
;     c2037
;     c203c
;     c2040
;     c2045
;     c2047
;     c2052
;     c2059
;     c206c
;     c208e
;     c2097
;     c20a0
;     c20b8
;     c20bd
;     return_1
;     return_2
;     return_3

; Stats:
;
;     Total size (Code + Data) = 194 bytes
;     Code                     = 194 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 95
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

