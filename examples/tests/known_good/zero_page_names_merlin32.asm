; Assemble with Merlin 32, which writes the program to the file DSK names
; (zero_page_names_merlin32), in the same folder ('.' is the macro folder, which
; Merlin 32 needs, though there are no macros):
;     merlin32 . zero_page_names_merlin32.asm

    typ $06
    dsk zero_page_names_merlin32

; Memory locations

; Zero page ($00-$ff)
workspace   equ $70
count       equ $70
speed       equ $70
temp        equ $71
result      equ $71
l0072       equ $72
flags       equ $73
level       equ $73
ptr         equ $74
source      equ $74
ptr_high    equ $75

    org $2000

pydis_start
start
    lda #1                                                            ; 2000: a9 01       ..
    sta workspace                                                     ; 2002: 85 70       .p
    jsr first                                                         ; 2004: 20 1f 20     .
    lda #2                                                            ; 2007: a9 02       ..
    sta workspace                                                     ; 2009: 85 70       .p
    jsr second                                                        ; 200b: 20 24 20     $
    jsr third                                                         ; 200e: 20 29 20     )
    lda temp                                                          ; 2011: a5 71       .q
    sta l0072                                                         ; 2013: 85 72       .r
    jsr fourth                                                        ; 2015: 20 2e 20     .
    jsr sixth                                                         ; 2018: 20 39 20     9
    jsr seventh                                                       ; 201b: 20 40 20     @
    rts                                                               ; 201e: 60          `

first
    ; On Entry:
    ;     count: 1
    ; 
    ; Used on entry:
    ;     count: $2021 cmp
    lda count                                                         ; 201f: a5 70       .p
    cmp #1                                                            ; 2021: c9 01       ..
    rts                                                               ; 2023: 60          `

second
    ; On Entry:
    ;     speed: 2
    ; 
    ; Used on entry:
    ;     speed: $2026 cpy
    ldy speed                                                         ; 2024: a4 70       .p
    cpy #2                                                            ; 2026: c0 02       ..
    rts                                                               ; 2028: 60          `

third
    ; On Exit:
    ;     result: 5
    ; 
    ; Used after the calls (call -> use):
    ;     result: $200e -> $2013 sta
    lda #5                                                            ; 2029: a9 05       ..
    sta result                                                        ; 202b: 85 71       .q
    rts                                                               ; 202d: 60          `

fourth
    ; On Entry:
    ;     level is an input
    ; 
    ; Used on entry:
    ;     level: $2030 jsr -> $2036 cpx
    lda #0                                                            ; 202e: a9 00       ..
    jsr fifth                                                         ; 2030: 20 34 20     4
    rts                                                               ; 2033: 60          `

fifth
    ; On Entry:
    ;     level is an input
    ; 
    ; Used on entry:
    ;     level: $2036 cpx
    ldx level                                                         ; 2034: a6 73       .s
    cpx #4                                                            ; 2036: e0 04       ..
    rts                                                               ; 2038: 60          `

sixth
    ; On Entry:
    ;     source and source+1 are inputs
    ; 
    ; Used on entry:
    ;     source: $203b lda
    ;     source+1: $203b lda
    ldy #0                                                            ; 2039: a0 00       ..
    lda (source),y                                                    ; 203b: b1 74       .t
    cmp #5                                                            ; 203d: c9 05       ..
    rts                                                               ; 203f: 60          `

seventh
    ; On Entry:
    ;     ptr and ptr_high are inputs
    ; 
    ; Used on entry:
    ;     ptr: $2042 lda
    ;     ptr_high: $2042 lda
    ldy #1                                                            ; 2040: a0 01       ..
    lda (ptr),y                                                       ; 2042: b1 74       .t
    cmp #6                                                            ; 2044: c9 06       ..
    rts                                                               ; 2046: 60          `

pydis_end


; Automatically generated labels:
;     l0072

; Stats:
;
;     Total size (Code + Data) = 71 bytes
;     Code                     = 71 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 36
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0
