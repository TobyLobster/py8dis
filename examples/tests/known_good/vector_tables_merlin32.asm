; Assemble with Merlin 32, which writes the program to the file DSK names
; (vector_tables_merlin32), in the same folder ('.' is the macro folder, which
; Merlin 32 needs, though there are no macros):
;     merlin32 . vector_tables_merlin32.asm

    typ $06
    dsk vector_tables_merlin32

; Memory locations

; Zero page ($00-$ff)
l0070   equ $70
l0071   equ $71
l0072   equ $72
l0077   equ $77
l0080   equ $80
l0081   equ $81

; Other
l0400   equ $0400
l0401   equ $0401

    org $2000

pydis_start
start
    jsr sub_c2010                                                     ; 2000: 20 10 20     .
    jsr sub_c2022                                                     ; 2003: 20 22 20     "
    jsr sub_c203b                                                     ; 2006: 20 3b 20     ;
    jsr sub_c204b                                                     ; 2009: 20 4b 20     K
    jsr sub_c2061                                                     ; 200c: 20 61 20     a
    rts                                                               ; 200f: 60          `

sub_c2010
    ; On Entry:
    ;     l0070 is an input
    lda l0070                                                         ; 2010: a5 70       .p
    and #2                                                            ; 2012: 29 02       ).
    tax                                                               ; 2014: aa          .
    ; Set l0400 to the address at l202d+X
    lda l202d,x                                                       ; 2015: bd 2d 20    .-
    sta l0400                                                         ; 2018: 8d 00 04    ...
    lda l202e,x                                                       ; 201b: bd 2e 20    ..
    sta l0401                                                         ; 201e: 8d 01 04    ...
    rts                                                               ; 2021: 60          `

sub_c2022
    lda l0401                                                         ; 2022: ad 01 04    ...
    cmp #$20 ; ' '                                                    ; 2025: c9 20       .
    bne return_1                                                      ; 2027: d0 03       ..
    jmp (l0400)                                                       ; 2029: 6c 00 04    l..

return_1
    rts                                                               ; 202c: 60          `

; A jump table of 2 entries (for the JMP through $0400)
l202d
l202e equ l202d+1
    da sub_c2031                                                      ; 202d: 31 20       1
    da sub_c2036                                                      ; 202f: 36 20       6

sub_c2031
    lda #0                                                            ; 2031: a9 00       ..
    sta l0071                                                         ; 2033: 85 71       .q
    rts                                                               ; 2035: 60          `

sub_c2036
    lda #1                                                            ; 2036: a9 01       ..
    sta l0071                                                         ; 2038: 85 71       .q
    rts                                                               ; 203a: 60          `

sub_c203b
    ; On Entry:
    ;     l0072 is an input
    lda l0072                                                         ; 203b: a5 72       .r
    and #2                                                            ; 203d: 29 02       ).
    tax                                                               ; 203f: aa          .
    ; Set l0080 to the address at l2055+X
    lda l2055,x                                                       ; 2040: bd 55 20    .U
    sta l0080                                                         ; 2043: 85 80       ..
    lda l2056,x                                                       ; 2045: bd 56 20    .V
    sta l0081                                                         ; 2048: 85 81       ..
    rts                                                               ; 204a: 60          `

sub_c204b
    ; On Entry:
    ;     l0080 and l0080+1 are inputs
    ldy #0                                                            ; 204b: a0 00       ..
    lda (l0080),y                                                     ; 204d: b1 80       ..
    bne return_2                                                      ; 204f: d0 03       ..
    jmp (l0080)                                                       ; 2051: 6c 80 00    l..

return_2
    rts                                                               ; 2054: 60          `

; A table of 2 words, indexed by X (0 or 2), the low bytes read at $2040, and the high bytes read at $2045
l2055
l2056 equ l2055+1
    da $2059, $205d                                                   ; 2055: 59 20 5d... Y ]
    asc 'One'                                                         ; 2059: 4f 6e 65    One
    dfb 0                                                             ; 205c: 00          .
    asc 'Two'                                                         ; 205d: 54 77 6f    Two
    dfb 0                                                             ; 2060: 00          .

sub_c2061
    lda #$2a ; '*'                                                    ; 2061: a9 2a       .*
    jsr sub_c2067                                                     ; 2063: 20 67 20     g
    rts                                                               ; 2066: 60          `

sub_c2067
    ; On Entry:
    ;     A: $2a
    sta l0077                                                         ; 2067: 85 77       .w  ; A=$2a
    rts                                                               ; 2069: 60          `

    asc ' a '                                                         ; 206a: 20 61 20     a
    dfb $a2, 2                                                        ; 206d: a2 02       ..
    asc ' a '                                                         ; 206f: 20 61 20     a
    dfb $ca, $60                                                      ; 2072: ca 60       .`
pydis_end

    err sub_c2031 - $2031
    err sub_c2036 - $2036

; Automatically generated labels:
;     l0070
;     l0071
;     l0072
;     l0077
;     l0080
;     l0081
;     l0400
;     l0401
;     l202d
;     l202e
;     l2055
;     l2056
;     return_1
;     return_2
;     sub_c2010
;     sub_c2022
;     sub_c2031
;     sub_c2036
;     sub_c203b
;     sub_c204b
;     sub_c2061
;     sub_c2067

; Stats:
;
;     Total size (Code + Data) = 116 bytes
;     Code                     = 90 bytes (78%)
;     Data                     = 26 bytes (22%)
;
;     Number of instructions   = 43
;     Number of data bytes     = 6 bytes
;     Number of data words     = 8 bytes
;     Number of string bytes   = 12 bytes
;     Number of strings        = 4
