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

    .org $2000

pydis_start:
start:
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

first:
    ; On Entry:
    ;     count: 1
    ; 
    ; Used on entry:
    ;     count: $2021 cmp
    lda count                                                         ; 201f: a5 70       .p
    cmp #1                                                            ; 2021: c9 01       ..
    rts                                                               ; 2023: 60          `

second:
    ; On Entry:
    ;     speed: 2
    ; 
    ; Used on entry:
    ;     speed: $2026 cpy
    ldy speed                                                         ; 2024: a4 70       .p
    cpy #2                                                            ; 2026: c0 02       ..
    rts                                                               ; 2028: 60          `

third:
    ; On Exit:
    ;     result: 5
    ; 
    ; Used after the calls (call -> use):
    ;     result: $200e -> $2013 sta
    lda #5                                                            ; 2029: a9 05       ..
    sta result                                                        ; 202b: 85 71       .q
    rts                                                               ; 202d: 60          `

fourth:
    ; On Entry:
    ;     level is an input
    ; 
    ; Used on entry:
    ;     level: $2030 jsr -> $2036 cpx
    lda #0                                                            ; 202e: a9 00       ..
    jsr fifth                                                         ; 2030: 20 34 20     4
    rts                                                               ; 2033: 60          `

fifth:
    ; On Entry:
    ;     level is an input
    ; 
    ; Used on entry:
    ;     level: $2036 cpx
    ldx level                                                         ; 2034: a6 73       .s
    cpx #4                                                            ; 2036: e0 04       ..
    rts                                                               ; 2038: 60          `

sixth:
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

seventh:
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

pydis_end:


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

