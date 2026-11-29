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
    ldx #4                                                            ; 2000: a2 04       ..  A:-- X:04 Y:-- n---z-
    ldy #6                                                            ; 2002: a0 06       ..  A:-- X:04 Y:06 n---z-
    jsr c2056                                                         ; 2004: 20 56 20     V  A:-- X:04 Y:06 -----c
    stx l0070                                                         ; 2007: 86 70       .p  A:-- X:04 Y:06 -----c [70]:04
    bcc c200b                                                         ; 2009: 90 00       ..  A:-- X:-- Y:-- ------ ; ALWAYS branch

; $200b referenced 1 time by $2009
c200b:
    jsr sub_c205e                                                     ; 200b: 20 5e 20     ^  A:-0 X:04 Y:06 -----c [70]:04
    and #$7f                                                          ; 200e: 29 7f       ).  A:00 X:04 Y:06 n---Zc [70]:04 ; A=0
    sta l0071                                                         ; 2010: 85 71       .q  A:00 X:04 Y:06 n---Zc [70]:04 [71]:00
    jsr sub_c2068                                                     ; 2012: 20 68 20     h  A:-- X:04 Y:0- -----c [70]:04 [71]:00
    bcc c2017                                                         ; 2015: 90 00       ..  A:-- X:-- Y:-- ------ ; ALWAYS branch

; $2017 referenced 1 time by $2015
c2017:
    ldx #9                                                            ; 2017: a2 09       ..  A:-- X:09 Y:0- n---zc [70]:04 [71]:00
    jsr sub_c206d                                                     ; 2019: 20 6d 20     m  A:-- X:-- Y:-- ------
    stx l0072                                                         ; 201c: 86 72       .r  A:-- X:-- Y:-- ------
    lda #1                                                            ; 201e: a9 01       ..  A:01 X:-- Y:-- n---z-
    ldx #2                                                            ; 2020: a2 02       ..  A:01 X:02 Y:-- n---z-
    ldy #3                                                            ; 2022: a0 03       ..  A:01 X:02 Y:03 n---z-
    clc                                                               ; 2024: 18          .   A:01 X:02 Y:03 n---zc
    jsr sub_c2076                                                     ; 2025: 20 76 20     v  A:01 X:02 Y:03 n---zc
    sta l0075                                                         ; 2028: 85 75       .u  A:01 X:02 Y:03 n---zc [75]:01 ; A=1
    stx l0076                                                         ; 202a: 86 76       .v  A:01 X:02 Y:03 n---zc [75]:01 [76]:02 ; X=2
    sty l0077                                                         ; 202c: 84 77       .w  A:01 X:02 Y:03 n---zc [75]:01 [76]:02 [77]:03 ; Y=3
    bcc c2030                                                         ; 202e: 90 00       ..  A:-- X:-- Y:-- ------ ; ALWAYS branch

; $2030 referenced 1 time by $202e
c2030:
    lda #1                                                            ; 2030: a9 01       ..  A:01 X:02 Y:03 n---zc [75]:01 [76]:02 [77]:03
    jsr sub_c2088                                                     ; 2032: 20 88 20     .  A:-- X:-- Y:03 -----c [75]:01 [76]:02 [77]:03
    sta l0078                                                         ; 2035: 85 78       .x  A:-- X:-- Y:03 -----c [75]:01 [76]:02 [77]:03
    ldx #5                                                            ; 2037: a2 05       ..  A:-- X:05 Y:03 n---zc [75]:01 [76]:02 [77]:03
    ldy #7                                                            ; 2039: a0 07       ..  A:-- X:05 Y:07 n---zc [75]:01 [76]:02 [77]:03
    jsr sub_c2091                                                     ; 203b: 20 91 20     .  A:-- X:05 Y:07 n---zc [75]:01 [76]:02 [77]:03
    bcc c2042                                                         ; 203e: 90 02       ..  A:-- X:-- Y:-- ------ ; ALWAYS branch

    sty l0079                                                         ; 2040: 84 79       .y  A:-- X:-- Y:-- ------
; $2042 referenced 1 time by $203e
c2042:
    stx l007a                                                         ; 2042: 86 7a       .z  A:-- X:-- Y:-- ------
    jsr sub_c2093                                                     ; 2044: 20 93 20     .  A:-- X:-- Y:-- ------
    php                                                               ; 2047: 08          .   A:-- X:-- Y:-- ------
    sei                                                               ; 2048: 78          x   A:-- X:-- Y:-- ---I--
    plp                                                               ; 2049: 28          (   A:-- X:-- Y:-- ------
    bcc c204d                                                         ; 204a: 90 01       ..  A:-- X:-- Y:-- -----C
    nop                                                               ; 204c: ea          .   A:-- X:-- Y:-- -----C
; $204d referenced 1 time by $204a
c204d:
    ldy #2                                                            ; 204d: a0 02       ..  A:-- X:-- Y:02 n---z-
    jsr sub_c2095                                                     ; 204f: 20 95 20     .  A:01 X:-- Y:02 n---z-
    jsr sub_c2098                                                     ; 2052: 20 98 20     .  A:01 X:-- Y:02 n---z- [7c]:02
    rts                                                               ; 2055: 60          `   A:-- X:-- Y:-- ------

; ***************************************************************************************
; On Exit:
;     C: clear
;     X is preserved
; 
; Used after the calls (call -> use):
;     C: $2004 -> $2009 bcc
;     X: $2004 -> $2007 stx
; ***************************************************************************************
; $2056 referenced 2 times by $2004, $206a
c2056:
    lda l0073                                                         ; 2056: a5 73       .s  A:-- X:04 Y:0- ------
    beq c205c                                                         ; 2058: f0 02       ..  A:-- X:04 Y:0- ----z-
    clc                                                               ; 205a: 18          .   A:-- X:04 Y:0- ----zc
    rts                                                               ; 205b: 60          `   A:-- X:-- Y:-- ------

; $205c referenced 1 time by $2058
c205c:
    clc                                                               ; 205c: 18          .   A:00 X:04 Y:0- n---Zc
    rts                                                               ; 205d: 60          `   A:-- X:-- Y:-- ------

; $205e referenced 1 time by $200b
sub_c205e:
    lda l0074                                                         ; 205e: a5 74       .t  A:-- X:04 Y:06 -----c [70]:04
    bmi c2065                                                         ; 2060: 30 03       0.  A:-- X:04 Y:06 n----c [70]:04
    lda #0                                                            ; 2062: a9 00       ..  A:00 X:04 Y:06 n---Zc [70]:04
    rts                                                               ; 2064: 60          `   A:-- X:-- Y:-- ------

; $2065 referenced 1 time by $2060
c2065:
    lda #$80                                                          ; 2065: a9 80       ..  A:80 X:04 Y:06 N---zc [70]:04
    rts                                                               ; 2067: 60          `   A:-- X:-- Y:-- ------

; ***************************************************************************************
; On Exit:
;     C: clear
; 
; Used after the calls (call -> use):
;     C: $2012 -> $2015 bcc
; ***************************************************************************************
; $2068 referenced 1 time by $2012
sub_c2068:
    ldy #1                                                            ; 2068: a0 01       ..  A:00 X:04 Y:01 n---zc [70]:04 [71]:00
    jmp c2056                                                         ; 206a: 4c 56 20    LV  A:-- X:-- Y:-- ------

; $206d referenced 1 time by $2019
sub_c206d:
    jsr sub_c2073                                                     ; 206d: 20 73 20     s  A:-- X:-- Y:-- ------
    ldx #2                                                            ; 2070: a2 02       ..  A:-- X:02 Y:-- n---z-
    rts                                                               ; 2072: 60          `   A:-- X:-- Y:-- ------

; $2073 referenced 1 time by $206d
sub_c2073:
    pla                                                               ; 2073: 68          h   A:-- X:09 Y:0- -----c [70]:04 [71]:00
    pla                                                               ; 2074: 68          h   A:-- X:09 Y:0- -----c [70]:04 [71]:00
    rts                                                               ; 2075: 60          `   A:-- X:-- Y:-- ------

; ***************************************************************************************
; On Exit:
;     A, X, Y and C are preserved
; 
; Used after the calls (call -> use):
;     A: $2025 -> $2028 sta
;     X: $2025 -> $202a stx
;     Y: $2025 -> $202c sty
;     C: $2025 -> $202e bcc
; ***************************************************************************************
; $2076 referenced 1 time by $2025
sub_c2076:
    ; push flags,A,X,Y onto the stack
    php                                                               ; 2076: 08          .   A:01 X:02 Y:03 n---zc
    pha                                                               ; 2077: 48          H   A:01 X:02 Y:03 n---zc
    txa                                                               ; 2078: 8a          .   A:02 X:02 Y:03 n---zc ; A=2
    pha                                                               ; 2079: 48          H   A:02 X:02 Y:03 n---zc
    tya                                                               ; 207a: 98          .   A:03 X:02 Y:03 n---zc ; A=3
    pha                                                               ; 207b: 48          H   A:03 X:02 Y:03 n---zc
    lda l0079                                                         ; 207c: a5 79       .y  A:-- X:02 Y:03 -----c ; Redundant instruction?
    tax                                                               ; 207e: aa          .   A:-- X:-- Y:03 -----c ; Redundant instruction?
    tay                                                               ; 207f: a8          .   A:-- X:-- Y:-- -----c ; Redundant instruction?
    sec                                                               ; 2080: 38          8   A:-- X:-- Y:-- -----C ; Redundant instruction?
    ; pull flags,A,X,Y from the stack
    pla                                                               ; 2081: 68          h   A:-- X:-- Y:-- -----C
    tay                                                               ; 2082: a8          .   A:-- X:-- Y:-- -----C
    pla                                                               ; 2083: 68          h   A:-- X:-- Y:-- -----C
    tax                                                               ; 2084: aa          .   A:-- X:-- Y:-- -----C
    pla                                                               ; 2085: 68          h   A:-- X:-- Y:-- -----C
    plp                                                               ; 2086: 28          (   A:-- X:-- Y:-- ------
    rts                                                               ; 2087: 60          `   A:-- X:-- Y:-- ------

; $2088 referenced 1 time by $2032
sub_c2088:
    pha                                                               ; 2088: 48          H   A:01 X:02 Y:03 n---zc [75]:01 [76]:02 [77]:03
    lda #7                                                            ; 2089: a9 07       ..  A:07 X:02 Y:03 n---zc [75]:01 [76]:02 [77]:03
    tsx                                                               ; 208b: ba          .   A:07 X:-- Y:03 -----c [75]:01 [76]:02 [77]:03
    sta l0101,x                                                       ; 208c: 9d 01 01    ... A:07 X:-- Y:03 -----c [75]:01 [76]:02 [77]:03
    pla                                                               ; 208f: 68          h   A:-- X:-- Y:03 -----c [75]:01 [76]:02 [77]:03
    rts                                                               ; 2090: 60          `   A:-- X:-- Y:-- ------

; ***************************************************************************************
; On Exit:
;     C: clear
;     X is preserved
; 
; Used after the calls (call -> use):
;     C: $203b -> $203e bcc
;     X: $203b -> $2042 stx
; ***************************************************************************************
; $2091 referenced 1 time by $203b
sub_c2091:
    clc                                                               ; 2091: 18          .   A:-- X:05 Y:07 n---zc [75]:01 [76]:02 [77]:03 ; Redundant instruction?
    rts                                                               ; 2092: 60          `   A:-- X:-- Y:-- ------

; ***************************************************************************************
; On Exit:
;     C is preserved
; 
; Used after the calls (call -> use):
;     C: $2044 -> $204a bcc
; ***************************************************************************************
; $2093 referenced 1 time by $2044
sub_c2093:
    nop                                                               ; 2093: ea          .   A:-- X:-- Y:-- ------
    rts                                                               ; 2094: 60          `   A:-- X:-- Y:-- ------

; ***************************************************************************************
; On Exit:
;     Y is preserved
; 
; Used after the calls (call -> use):
;     Y: $204f -> $2052 jsr -> $2098 sty
; ***************************************************************************************
; $2095 referenced 1 time by $204f
sub_c2095:
    lda #1                                                            ; 2095: a9 01       ..  A:01 X:-- Y:02 n---z-
    rts                                                               ; 2097: 60          `   A:-- X:-- Y:-- ------

; ***************************************************************************************
; On Entry:
;     Y: 2
; 
; Used on entry:
;     Y: $2098 sty
; ***************************************************************************************
; $2098 referenced 1 time by $2052
sub_c2098:
    sty l007c                                                         ; 2098: 84 7c       .|  A:01 X:-- Y:02 n---z- [7c]:02 ; Y=2
    rts                                                               ; 209a: 60          `   A:-- X:-- Y:-- ------

pydis_end:


; Label references by decreasing frequency:
;     c2056:       2
;     l0079:       2
;     c200b:       1
;     c2017:       1
;     c2030:       1
;     c2042:       1
;     c204d:       1
;     c205c:       1
;     c2065:       1
;     l0070:       1
;     l0071:       1
;     l0072:       1
;     l0073:       1
;     l0074:       1
;     l0075:       1
;     l0076:       1
;     l0077:       1
;     l0078:       1
;     l007a:       1
;     l007c:       1
;     l0101:       1
;     sub_c205e:   1
;     sub_c2068:   1
;     sub_c206d:   1
;     sub_c2073:   1
;     sub_c2076:   1
;     sub_c2088:   1
;     sub_c2091:   1
;     sub_c2093:   1
;     sub_c2095:   1
;     sub_c2098:   1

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

