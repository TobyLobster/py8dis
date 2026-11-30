; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
workspace   = $0070
count       = $0070
speed       = $0070
temp        = $0071
result      = $0071
l0072       = $0072
flags       = $0073
level       = $0073
ptr         = $0074
source      = $0074
ptr_high    = $0075
ptr1_low    = $0076
ptr1_high   = $0077
iac_low     = $0078
iac_mid1    = $0079
iac_mid2    = $007a
iac_high    = $007b
ptr2_low    = $0080
ptr2_high   = $0081
res_lo      = $0086
res_hi      = $0087

    .org $2000

pydis_start:
start:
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

first:
    ; On Entry:
    ;     count: 1
    ; 
    ; Used on entry:
    ;     count: $2035 cmp
    lda count                                                         ; 2033: a5 70       .p
    cmp #1                                                            ; 2035: c9 01       ..
    rts                                                               ; 2037: 60          `

second:
    ; On Entry:
    ;     speed: 2
    ; 
    ; Used on entry:
    ;     speed: $203a cpy
    ldy speed                                                         ; 2038: a4 70       .p
    cpy #2                                                            ; 203a: c0 02       ..
    rts                                                               ; 203c: 60          `

third:
    ; On Exit:
    ;     result: 5
    ; 
    ; Used after the calls (call -> use):
    ;     result: $200e -> $2013 sta
    lda #5                                                            ; 203d: a9 05       ..
    sta result                                                        ; 203f: 85 71       .q
    rts                                                               ; 2041: 60          `

fourth:
    ; On Entry:
    ;     level is an input
    ; 
    ; Used on entry:
    ;     level: $2044 jsr -> $204a cpx
    lda #0                                                            ; 2042: a9 00       ..
    jsr fifth                                                         ; 2044: 20 48 20     H
    rts                                                               ; 2047: 60          `

fifth:
    ; On Entry:
    ;     level is an input
    ; 
    ; Used on entry:
    ;     level: $204a cpx
    ldx level                                                         ; 2048: a6 73       .s
    cpx #4                                                            ; 204a: e0 04       ..
    rts                                                               ; 204c: 60          `

sixth:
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

seventh:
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

eighth:
    ; On Entry:
    ;     ptr2: $4000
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

ninth:
    ; On Exit:
    ;     res: $1234
    ; 
    ; Used after the calls (call -> use):
    ;     res_hi: $2029 -> $202e ora
    ;     res_lo: $2029 -> $202e ora
    lda #$34 ; '4'                                                    ; 206d: a9 34       .4
    sta res_lo                                                        ; 206f: 85 86       ..
    lda #$12                                                          ; 2071: a9 12       ..
    sta res_hi                                                        ; 2073: 85 87       ..
    rts                                                               ; 2075: 60          `

pydis_end:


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

