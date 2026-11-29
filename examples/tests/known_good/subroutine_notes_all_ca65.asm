; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
l0070   = $0070
l0071   = $0071
l0072   = $0072
l0073   = $0073
l0074   = $0074
l0075   = $0075
l0076   = $0076
l0077   = $0077
l0078   = $0078
l0079   = $0079
l007a   = $007a
l007c   = $007c

; Stack ($0100-$01ff)
l0101   = $0101

    .org $2000

pydis_start:
start:
    ldx #4                                                            ; 2000: a2 04       ..
    ldy #6                                                            ; 2002: a0 06       ..
    jsr c2056                                                         ; 2004: 20 56 20     V
    stx l0070                                                         ; 2007: 86 70       .p
    bcc c200b                                                         ; 2009: 90 00       ..  ; ALWAYS branch

c200b:
    jsr sub_c205e                                                     ; 200b: 20 5e 20     ^
    and #$7f                                                          ; 200e: 29 7f       ).  ; A=0
    sta l0071                                                         ; 2010: 85 71       .q
    jsr sub_c2068                                                     ; 2012: 20 68 20     h
    bcc c2017                                                         ; 2015: 90 00       ..  ; ALWAYS branch

c2017:
    ldx #9                                                            ; 2017: a2 09       ..
    jsr sub_c206d                                                     ; 2019: 20 6d 20     m
    stx l0072                                                         ; 201c: 86 72       .r
    lda #1                                                            ; 201e: a9 01       ..
    ldx #2                                                            ; 2020: a2 02       ..
    ldy #3                                                            ; 2022: a0 03       ..
    clc                                                               ; 2024: 18          .
    jsr sub_c2076                                                     ; 2025: 20 76 20     v
    sta l0075                                                         ; 2028: 85 75       .u  ; A=1
    stx l0076                                                         ; 202a: 86 76       .v  ; X=2
    sty l0077                                                         ; 202c: 84 77       .w  ; Y=3
    bcc c2030                                                         ; 202e: 90 00       ..  ; ALWAYS branch

c2030:
    lda #1                                                            ; 2030: a9 01       ..
    jsr sub_c2088                                                     ; 2032: 20 88 20     .
    sta l0078                                                         ; 2035: 85 78       .x
    ldx #5                                                            ; 2037: a2 05       ..
    ldy #7                                                            ; 2039: a0 07       ..
    jsr sub_c2091                                                     ; 203b: 20 91 20     .
    bcc c2042                                                         ; 203e: 90 02       ..  ; ALWAYS branch

    sty l0079                                                         ; 2040: 84 79       .y
c2042:
    stx l007a                                                         ; 2042: 86 7a       .z
    jsr sub_c2093                                                     ; 2044: 20 93 20     .
    php                                                               ; 2047: 08          .
    sei                                                               ; 2048: 78          x
    plp                                                               ; 2049: 28          (
    bcc c204d                                                         ; 204a: 90 01       ..
    nop                                                               ; 204c: ea          .
c204d:
    ldy #2                                                            ; 204d: a0 02       ..
    jsr sub_c2095                                                     ; 204f: 20 95 20     .
    jsr sub_c2098                                                     ; 2052: 20 98 20     .
    rts                                                               ; 2055: 60          `

c2056:
    ; On Entry:
    ;     l0073 is an input
    ; On Exit:
    ;     C: clear
    ;     X, Y and V are preserved
    ;     Stack: 0 bytes
    lda l0073                                                         ; 2056: a5 73       .s
    beq c205c                                                         ; 2058: f0 02       ..
    clc                                                               ; 205a: 18          .
    rts                                                               ; 205b: 60          `

c205c:
    clc                                                               ; 205c: 18          .
    rts                                                               ; 205d: 60          `

sub_c205e:
    ; On Entry:
    ;     l0074 is an input
    ; On Exit:
    ;     X, Y, C and V are preserved
    ;     Stack: 0 bytes
    lda l0074                                                         ; 205e: a5 74       .t
    bmi c2065                                                         ; 2060: 30 03       0.
    lda #0                                                            ; 2062: a9 00       ..
    rts                                                               ; 2064: 60          `

c2065:
    lda #$80                                                          ; 2065: a9 80       ..
    rts                                                               ; 2067: 60          `

sub_c2068:
    ; On Entry:
    ;     l0073 is an input
    ; On Exit:
    ;     C: clear
    ;     X and V are preserved
    ;     Stack: 0 bytes
    ldy #1                                                            ; 2068: a0 01       ..
    jmp c2056                                                         ; 206a: 4c 56 20    LV

sub_c206d:
    jsr sub_c2073                                                     ; 206d: 20 73 20     s
    ldx #2                                                            ; 2070: a2 02       ..
    rts                                                               ; 2072: 60          `

sub_c2073:
    pla                                                               ; 2073: 68          h
    pla                                                               ; 2074: 68          h
    rts                                                               ; 2075: 60          `

sub_c2076:
    ; On Exit:
    ;     A, X, Y, C, Z, V and N are preserved
    ;     Stack: 4 bytes
    ; push flags,A,X,Y onto the stack
    php                                                               ; 2076: 08          .
    pha                                                               ; 2077: 48          H
    txa                                                               ; 2078: 8a          .   ; A=2
    pha                                                               ; 2079: 48          H
    tya                                                               ; 207a: 98          .   ; A=3
    pha                                                               ; 207b: 48          H
    lda l0079                                                         ; 207c: a5 79       .y  ; Redundant instruction?
    tax                                                               ; 207e: aa          .   ; Redundant instruction?
    tay                                                               ; 207f: a8          .   ; Redundant instruction?
    sec                                                               ; 2080: 38          8   ; Redundant instruction?
    ; pull flags,A,X,Y from the stack
    pla                                                               ; 2081: 68          h
    tay                                                               ; 2082: a8          .
    pla                                                               ; 2083: 68          h
    tax                                                               ; 2084: aa          .
    pla                                                               ; 2085: 68          h
    plp                                                               ; 2086: 28          (
    rts                                                               ; 2087: 60          `

sub_c2088:
    ; On Exit:
    ;     Y, C and V are preserved
    ;     Stack: 1 byte
    pha                                                               ; 2088: 48          H
    lda #7                                                            ; 2089: a9 07       ..
    tsx                                                               ; 208b: ba          .
    sta l0101,x                                                       ; 208c: 9d 01 01    ...
    pla                                                               ; 208f: 68          h
    rts                                                               ; 2090: 60          `

sub_c2091:
    ; On Exit:
    ;     C: clear
    ;     A, X, Y, Z, V and N are preserved
    ;     Stack: 0 bytes
    clc                                                               ; 2091: 18          .   ; Technically not needed, given the existing callers
    rts                                                               ; 2092: 60          `

sub_c2093:
    ; On Exit:
    ;     A, X, Y, C, Z, V and N are preserved
    ;     Stack: 0 bytes
    nop                                                               ; 2093: ea          .
    rts                                                               ; 2094: 60          `

sub_c2095:
    ; On Exit:
    ;     A: 1
    ;     Z: clear
    ;     N: clear
    ;     X, Y, C and V are preserved
    ;     Stack: 0 bytes
    lda #1                                                            ; 2095: a9 01       ..
    rts                                                               ; 2097: 60          `

sub_c2098:
    ; On Entry:
    ;     Y: 2
    ; On Exit:
    ;     l007c: 2
    ;     A, X, Y, C, Z, V and N are preserved
    ;     Stack: 0 bytes
    sty l007c                                                         ; 2098: 84 7c       .|  ; Y=2
    rts                                                               ; 209a: 60          `

pydis_end:


; Automatically generated labels:
;     c200b
;     c2017
;     c2030
;     c2042
;     c204d
;     c2056
;     c205c
;     c2065
;     l0070
;     l0071
;     l0072
;     l0073
;     l0074
;     l0075
;     l0076
;     l0077
;     l0078
;     l0079
;     l007a
;     l007c
;     l0101
;     sub_c205e
;     sub_c2068
;     sub_c206d
;     sub_c2073
;     sub_c2076
;     sub_c2088
;     sub_c2091
;     sub_c2093
;     sub_c2095
;     sub_c2098

; Stats:
;
;     Total size (Code + Data) = 155 bytes
;     Code                     = 155 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 92
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

