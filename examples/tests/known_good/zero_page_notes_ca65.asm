; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
count   = $0070
ptr     = $0072
temp    = $0074
flag    = $0075
counter = $0076
result  = $0077

; Other
l0400   = $0400
l0401   = $0401

    .org $2000

pydis_start:
start:
    jsr sub_c202f                                                     ; 2000: 20 2f 20     /
    lda #3                                                            ; 2003: a9 03       ..
    sta count                                                         ; 2005: 85 70       .p
    ldy #0                                                            ; 2007: a0 00       ..
    jsr sub_c203a                                                     ; 2009: 20 3a 20     :
    lda #3                                                            ; 200c: a9 03       ..
    sta count                                                         ; 200e: 85 70       .p
    ldy #1                                                            ; 2010: a0 01       ..
    jsr sub_c203a                                                     ; 2012: 20 3a 20     :
    jsr sub_c2043                                                     ; 2015: 20 43 20     C
    lda result                                                        ; 2018: a5 77       .w
    sta l0400                                                         ; 201a: 8d 00 04    ...
    jsr sub_c2048                                                     ; 201d: 20 48 20     H
    beq c2023                                                         ; 2020: f0 01       ..
    nop                                                               ; 2022: ea          .
c2023:
    jsr sub_c204b                                                     ; 2023: 20 4b 20     K
    jsr sub_c2051                                                     ; 2026: 20 51 20     Q
    ldx #9                                                            ; 2029: a2 09       ..
    jsr sub_c2054                                                     ; 202b: 20 54 20     T
    rts                                                               ; 202e: 60          `

sub_c202f:
    lda temp                                                          ; 202f: a5 74       .t
    pha                                                               ; 2031: 48          H
    lda #0                                                            ; 2032: a9 00       ..
    sta temp                                                          ; 2034: 85 74       .t
    pla                                                               ; 2036: 68          h
    sta temp                                                          ; 2037: 85 74       .t
    rts                                                               ; 2039: 60          `

sub_c203a:
    ; On Entry:
    ;     Y: 0 or 1
    ;     count: 3
    ;     ptr and ptr+1 are inputs
    ; 
    ; Used on entry:
    ;     Y: $203a lda
    ;     count: $203d adc
    ;     ptr: $203a lda
    ;     ptr+1: $203a lda
    lda (ptr),y                                                       ; 203a: b1 72       .r
    clc                                                               ; 203c: 18          .
    adc count                                                         ; 203d: 65 70       ep
    sta l0401                                                         ; 203f: 8d 01 04    ...
    rts                                                               ; 2042: 60          `

sub_c2043:
    ; On Exit:
    ;     result: 0
    ; 
    ; Used after the calls (call -> use):
    ;     result: $2015 -> $201a sta
    lda #0                                                            ; 2043: a9 00       ..
    sta result                                                        ; 2045: 85 77       .w
    rts                                                               ; 2047: 60          `

sub_c2048:
    ; On Entry:
    ;     temp is an input
    ; 
    ; Used on entry:
    ;     temp: $204a rts -> $2020 beq
    lda temp                                                          ; 2048: a5 74       .t
    rts                                                               ; 204a: 60          `

sub_c204b:
    ; On Entry:
    ;     flag is an input
    ; 
    ; Used on entry:
    ;     flag: $204d bmi
    bit flag                                                          ; 204b: 24 75       $u
    bmi return_1                                                      ; 204d: 30 01       0.
    nop                                                               ; 204f: ea          .
return_1:
    rts                                                               ; 2050: 60          `

sub_c2051:
    ; On Entry:
    ;     counter is an input
    ; 
    ; Used on entry:
    ;     counter: $2051 inc
    inc counter                                                       ; 2051: e6 76       .v
    rts                                                               ; 2053: 60          `

sub_c2054:
    ; On Entry:
    ;     X: 9
    ; 
    ; Used on entry:
    ;     X: $2054 stx
    stx temp                                                          ; 2054: 86 74       .t  ; X=9
    rts                                                               ; 2056: 60          `

pydis_end:


; Automatically generated labels:
;     c2023
;     l0400
;     l0401
;     return_1
;     sub_c202f
;     sub_c203a
;     sub_c2043
;     sub_c2048
;     sub_c204b
;     sub_c2051
;     sub_c2054

; Stats:
;
;     Total size (Code + Data) = 87 bytes
;     Code                     = 87 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 45
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

