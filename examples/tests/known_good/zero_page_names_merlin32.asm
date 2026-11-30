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
ptr1_low    equ $76
ptr1_high   equ $77
iac_low     equ $78
iac_mid1    equ $79
iac_mid2    equ $7a
iac_high    equ $7b
ptr2_low    equ $80
ptr2_high   equ $81
res_lo      equ $86
res_hi      equ $87

    org $2000

pydis_start
start
    lda #1                                                            ; 2000: a9 01       ..
    sta workspace                                                     ; 2002: 85 70       .p
    jsr first                                                         ; 2004: 20 33 20     3
    lda #2                                                            ; 2007: a9 02       ..
    sta workspace                                                     ; 2009: 85 70       .p
    jsr second                                                        ; 200b: 20 38 20     8
    jsr third                                                         ; 200e: 20 3d 20     =
    lda temp                                                          ; 2011: a5 71       .q
    sta l0072                                                         ; 2013: 85 72       .r
    jsr fourth                                                        ; 2015: 20 42 20     B
    jsr sixth                                                         ; 2018: 20 4d 20     M
    jsr seventh                                                       ; 201b: 20 54 20     T
    lda #0                                                            ; 201e: a9 00       ..
    sta ptr2_low                                                      ; 2020: 85 80       ..
    lda #$40 ; '@'                                                    ; 2022: a9 40       .@
    sta ptr2_high                                                     ; 2024: 85 81       ..
    jsr eighth                                                        ; 2026: 20 5b 20     [
    jsr ninth                                                         ; 2029: 20 6d 20     m
    lda res_lo                                                        ; 202c: a5 86       ..
    ora res_hi                                                        ; 202e: 05 87       ..  ; A=$36
    sta l0072                                                         ; 2030: 85 72       .r
    rts                                                               ; 2032: 60          `

first
    ; On Entry:
    ;     count: 1
    ; 
    ; Used on entry:
    ;     count: $2035 cmp
    lda count                                                         ; 2033: a5 70       .p
    cmp #1                                                            ; 2035: c9 01       ..
    rts                                                               ; 2037: 60          `

second
    ; On Entry:
    ;     speed: 2
    ; 
    ; Used on entry:
    ;     speed: $203a cpy
    ldy speed                                                         ; 2038: a4 70       .p
    cpy #2                                                            ; 203a: c0 02       ..
    rts                                                               ; 203c: 60          `

third
    ; On Exit:
    ;     result: 5
    ; 
    ; Used after the calls (call -> use):
    ;     result: $200e -> $2013 sta
    lda #5                                                            ; 203d: a9 05       ..
    sta result                                                        ; 203f: 85 71       .q
    rts                                                               ; 2041: 60          `

fourth
    ; On Entry:
    ;     level is an input
    ; 
    ; Used on entry:
    ;     level: $2044 jsr -> $204a cpx
    lda #0                                                            ; 2042: a9 00       ..
    jsr fifth                                                         ; 2044: 20 48 20     H
    rts                                                               ; 2047: 60          `

fifth
    ; On Entry:
    ;     level is an input
    ; 
    ; Used on entry:
    ;     level: $204a cpx
    ldx level                                                         ; 2048: a6 73       .s
    cpx #4                                                            ; 204a: e0 04       ..
    rts                                                               ; 204c: 60          `

sixth
    ; On Entry:
    ;     source and source+1 are inputs
    ; 
    ; Used on entry:
    ;     source: $204f lda
    ;     source+1: $204f lda
    ldy #0                                                            ; 204d: a0 00       ..
    lda (source),y                                                    ; 204f: b1 74       .t
    cmp #5                                                            ; 2051: c9 05       ..
    rts                                                               ; 2053: 60          `

seventh
    ; On Entry:
    ;     ptr and ptr_high are inputs
    ; 
    ; Used on entry:
    ;     ptr: $2056 lda
    ;     ptr_high: $2056 lda
    ldy #1                                                            ; 2054: a0 01       ..
    lda (ptr),y                                                       ; 2056: b1 74       .t
    cmp #6                                                            ; 2058: c9 06       ..
    rts                                                               ; 205a: 60          `

eighth
    ; On Entry:
    ;     ptr2: 4000
    ;     iac and ptr1 are inputs
    ; 
    ; Used on entry:
    ;     iac_high: $2066 adc
    ;     iac_low: $2060 adc
    ;     iac_mid1: $2062 adc
    ;     iac_mid2: $2064 adc
    ;     ptr1_high: $205d lda
    ;     ptr1_low: $205d lda
    ;     ptr2_high: $2068 adc
    ;     ptr2_low: $2068 adc
    ldy #0                                                            ; 205b: a0 00       ..
    lda (ptr1_low),y                                                  ; 205d: b1 76       .v
    clc                                                               ; 205f: 18          .
    adc iac_low                                                       ; 2060: 65 78       ex
    adc iac_mid1                                                      ; 2062: 65 79       ey
    adc iac_mid2                                                      ; 2064: 65 7a       ez
    adc iac_high                                                      ; 2066: 65 7b       e{
    adc (ptr2_low),y                                                  ; 2068: 71 80       q.  ; Offset Y=0
    sta l0072                                                         ; 206a: 85 72       .r
    rts                                                               ; 206c: 60          `

ninth
    ; On Exit:
    ;     res: 1234
    ; 
    ; Used after the calls (call -> use):
    ;     res_hi: $2029 -> $202e ora
    ;     res_lo: $2029 -> $202e ora
    lda #$34 ; '4'                                                    ; 206d: a9 34       .4
    sta res_lo                                                        ; 206f: 85 86       ..
    lda #$12                                                          ; 2071: a9 12       ..
    sta res_hi                                                        ; 2073: 85 87       ..
    rts                                                               ; 2075: 60          `

pydis_end


; Automatically generated labels:
;     l0072

; Stats:
;
;     Total size (Code + Data) = 118 bytes
;     Code                     = 118 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 60
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0
