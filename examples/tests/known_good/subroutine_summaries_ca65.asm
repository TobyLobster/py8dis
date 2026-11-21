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
l007b   = $007b

; Stack ($0100-$01ff)
l0101   = $0101

    .org $2000

pydis_start:
start:
    ldx #4                                                            ; 2000: a2 04       ..  A:-- X:04 Y:-- n---z-
    ldy #6                                                            ; 2002: a0 06       ..  A:-- X:04 Y:06 n---z-
    jsr c204e                                                         ; 2004: 20 4e 20     N  A:-- X:04 Y:06 -----c
    stx l0070                                                         ; 2007: 86 70       .p  A:-- X:04 Y:06 -----c [70]:04
    bcc c200b                                                         ; 2009: 90 00       ..  A:-- X:-- Y:-- ------ ; ALWAYS branch

; $200b referenced 1 time by $2009
c200b:
    jsr sub_c2056                                                     ; 200b: 20 56 20     V  A:-0 X:04 Y:06 -----c [70]:04
    and #$7f                                                          ; 200e: 29 7f       ).  A:00 X:04 Y:06 n---Zc [70]:04 ; A=0
    sta l0071                                                         ; 2010: 85 71       .q  A:00 X:04 Y:06 n---Zc [70]:04 [71]:00
    jsr sub_c2060                                                     ; 2012: 20 60 20     `  A:-- X:04 Y:-- -----c [70]:04 [71]:00
    bcc c2017                                                         ; 2015: 90 00       ..  A:-- X:-- Y:-- ------ ; ALWAYS branch

; $2017 referenced 1 time by $2015
c2017:
    ldx #9                                                            ; 2017: a2 09       ..  A:-- X:09 Y:-- n---zc [70]:04 [71]:00
    jsr sub_c2065                                                     ; 2019: 20 65 20     e  A:-- X:-- Y:-- ------
    stx l0072                                                         ; 201c: 86 72       .r  A:-- X:-- Y:-- ------
    lda #1                                                            ; 201e: a9 01       ..  A:01 X:-- Y:-- n---z-
    ldx #2                                                            ; 2020: a2 02       ..  A:01 X:02 Y:-- n---z-
    ldy #3                                                            ; 2022: a0 03       ..  A:01 X:02 Y:03 n---z-
    clc                                                               ; 2024: 18          .   A:01 X:02 Y:03 n---zc
    jsr sub_c206e                                                     ; 2025: 20 6e 20     n  A:01 X:02 Y:03 n---zc
    sta l0075                                                         ; 2028: 85 75       .u  A:01 X:02 Y:03 n---zc [75]:01 ; A=1
    stx l0076                                                         ; 202a: 86 76       .v  A:01 X:02 Y:03 n---zc [75]:01 [76]:02 ; X=2
    sty l0077                                                         ; 202c: 84 77       .w  A:01 X:02 Y:03 n---zc [75]:01 [76]:02 [77]:03 ; Y=3
    bcc c2030                                                         ; 202e: 90 00       ..  A:-- X:-- Y:-- ------ ; ALWAYS branch

; $2030 referenced 1 time by $202e
c2030:
    lda #1                                                            ; 2030: a9 01       ..  A:01 X:02 Y:03 n---zc [75]:01 [76]:02 [77]:03
    jsr sub_c2080                                                     ; 2032: 20 80 20     .  A:-- X:-- Y:03 -----c [75]:01 [76]:02 [77]:03
    sta l0078                                                         ; 2035: 85 78       .x  A:-- X:-- Y:03 -----c [75]:01 [76]:02 [77]:03
    ldx #5                                                            ; 2037: a2 05       ..  A:-- X:05 Y:03 n---zc [75]:01 [76]:02 [77]:03
    ldy #7                                                            ; 2039: a0 07       ..  A:-- X:05 Y:07 n---zc [75]:01 [76]:02 [77]:03
    jsr sub_c2089                                                     ; 203b: 20 89 20     .  A:-- X:05 Y:07 n---zc [75]:01 [76]:02 [77]:03
    bcc c2042                                                         ; 203e: 90 02       ..  A:-- X:-- Y:-- ------ ; ALWAYS branch

    sty l0079                                                         ; 2040: 84 79       .y  A:-- X:-- Y:-- ------
; $2042 referenced 1 time by $203e
c2042:
    stx l007a                                                         ; 2042: 86 7a       .z  A:-- X:-- Y:-- ------
    jsr sub_c208b                                                     ; 2044: 20 8b 20     .  A:-- X:-- Y:-- ------
    php                                                               ; 2047: 08          .   A:-- X:-- Y:-- ------
    sei                                                               ; 2048: 78          x   A:-- X:-- Y:-- ---I--
    plp                                                               ; 2049: 28          (   A:-- X:-- Y:-- ------
    bcc return_1                                                      ; 204a: 90 01       ..  A:-- X:-- Y:-- -----C
    nop                                                               ; 204c: ea          .   A:-- X:-- Y:-- -----C
; $204d referenced 1 time by $204a
return_1:
    rts                                                               ; 204d: 60          `   A:-- X:-- Y:-- ------

; ***************************************************************************************
; On Exit:
;     C: clear
;     X is preserved
; 
; Used after the calls (call -> use):
;     C: $2004 -> $2009 bcc
;     X: $2004 -> $2007 stx
; ***************************************************************************************
; $204e referenced 2 times by $2004, $2062
c204e:
    lda l0073                                                         ; 204e: a5 73       .s  A:-- X:-- Y:-- ------
    beq c2054                                                         ; 2050: f0 02       ..  A:-- X:-- Y:-- ----z-
    clc                                                               ; 2052: 18          .   A:-- X:-- Y:-- ----zc
    rts                                                               ; 2053: 60          `   A:-- X:-- Y:-- ------

; $2054 referenced 1 time by $2050
c2054:
    clc                                                               ; 2054: 18          .   A:00 X:-- Y:-- n---Zc
    rts                                                               ; 2055: 60          `   A:-- X:-- Y:-- ------

; $2056 referenced 1 time by $200b
sub_c2056:
    lda l0074                                                         ; 2056: a5 74       .t  A:-- X:-- Y:-- ------
    bmi c205d                                                         ; 2058: 30 03       0.  A:-- X:-- Y:-- n-----
    lda #0                                                            ; 205a: a9 00       ..  A:00 X:-- Y:-- n---Z-
    rts                                                               ; 205c: 60          `   A:-- X:-- Y:-- ------

; $205d referenced 1 time by $2058
c205d:
    lda #$80                                                          ; 205d: a9 80       ..  A:80 X:-- Y:-- N---z-
    rts                                                               ; 205f: 60          `   A:-- X:-- Y:-- ------

; ***************************************************************************************
; On Exit:
;     C: clear
; 
; Used after the calls (call -> use):
;     C: $2012 -> $2015 bcc
; ***************************************************************************************
; $2060 referenced 1 time by $2012
sub_c2060:
    ldy #1                                                            ; 2060: a0 01       ..  A:-- X:-- Y:01 n---z-
    jmp c204e                                                         ; 2062: 4c 4e 20    LN  A:-- X:-- Y:-- ------

; $2065 referenced 1 time by $2019
sub_c2065:
    jsr sub_c206b                                                     ; 2065: 20 6b 20     k  A:-- X:-- Y:-- ------
    ldx #2                                                            ; 2068: a2 02       ..  A:-- X:02 Y:-- n---z-
    rts                                                               ; 206a: 60          `   A:-- X:-- Y:-- ------

; $206b referenced 1 time by $2065
sub_c206b:
    pla                                                               ; 206b: 68          h   A:-- X:-- Y:-- ------
    pla                                                               ; 206c: 68          h   A:-- X:-- Y:-- ------
    rts                                                               ; 206d: 60          `   A:-- X:-- Y:-- ------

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
; $206e referenced 1 time by $2025
sub_c206e:
    ; push flags,A,X,Y onto the stack
    php                                                               ; 206e: 08          .   A:-- X:-- Y:-- ------
    pha                                                               ; 206f: 48          H   A:-- X:-- Y:-- ------
    txa                                                               ; 2070: 8a          .   A:-- X:-- Y:-- ------
    pha                                                               ; 2071: 48          H   A:-- X:-- Y:-- ------
    tya                                                               ; 2072: 98          .   A:-- X:-- Y:-- ------
    pha                                                               ; 2073: 48          H   A:-- X:-- Y:-- ------
    lda l0079                                                         ; 2074: a5 79       .y  A:-- X:-- Y:-- ------ ; Redundant instruction?
    tax                                                               ; 2076: aa          .   A:-- X:-- Y:-- ------ ; Redundant instruction?
    tay                                                               ; 2077: a8          .   A:-- X:-- Y:-- ------ ; Redundant instruction?
    sec                                                               ; 2078: 38          8   A:-- X:-- Y:-- -----C ; Redundant instruction?
    ; pull flags,A,X,Y from the stack
    pla                                                               ; 2079: 68          h   A:-- X:-- Y:-- -----C
    tay                                                               ; 207a: a8          .   A:-- X:-- Y:-- -----C
    pla                                                               ; 207b: 68          h   A:-- X:-- Y:-- -----C
    tax                                                               ; 207c: aa          .   A:-- X:-- Y:-- -----C
    pla                                                               ; 207d: 68          h   A:-- X:-- Y:-- -----C
    plp                                                               ; 207e: 28          (   A:-- X:-- Y:-- ------
    rts                                                               ; 207f: 60          `   A:-- X:-- Y:-- ------

; $2080 referenced 1 time by $2032
sub_c2080:
    pha                                                               ; 2080: 48          H   A:-- X:-- Y:-- ------
    lda #7                                                            ; 2081: a9 07       ..  A:07 X:-- Y:-- n---z-
    tsx                                                               ; 2083: ba          .   A:07 X:-- Y:-- ------
    sta l0101,x                                                       ; 2084: 9d 01 01    ... A:07 X:-- Y:-- ------
    pla                                                               ; 2087: 68          h   A:-- X:-- Y:-- ------
    rts                                                               ; 2088: 60          `   A:-- X:-- Y:-- ------

; ***************************************************************************************
; On Exit:
;     C: clear
;     X is preserved
; 
; Used after the calls (call -> use):
;     C: $203b -> $203e bcc
;     X: $203b -> $2042 stx
; ***************************************************************************************
; $2089 referenced 1 time by $203b
sub_c2089:
    clc                                                               ; 2089: 18          .   A:-- X:-- Y:-- -----c
    rts                                                               ; 208a: 60          `   A:-- X:-- Y:-- ------

; ***************************************************************************************
; On Exit:
;     C is preserved
; 
; Used after the calls (call -> use):
;     C: $2044 -> $204a bcc
; ***************************************************************************************
; $208b referenced 1 time by $2044
sub_c208b:
    sta l007b                                                         ; 208b: 85 7b       .{  A:-- X:-- Y:-- ------
    rts                                                               ; 208d: 60          `   A:-- X:-- Y:-- ------

pydis_end:


; Label references by decreasing frequency:
;     c204e:       2
;     l0079:       2
;     c200b:       1
;     c2017:       1
;     c2030:       1
;     c2042:       1
;     c2054:       1
;     c205d:       1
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
;     l007b:       1
;     l0101:       1
;     return_1:    1
;     sub_c2056:   1
;     sub_c2060:   1
;     sub_c2065:   1
;     sub_c206b:   1
;     sub_c206e:   1
;     sub_c2080:   1
;     sub_c2089:   1
;     sub_c208b:   1

; Automatically generated labels:
;     c200b
;     c2017
;     c2030
;     c2042
;     c204e
;     c2054
;     c205d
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
;     l007b
;     l0101
;     return_1
;     sub_c2056
;     sub_c2060
;     sub_c2065
;     sub_c206b
;     sub_c206e
;     sub_c2080
;     sub_c2089
;     sub_c208b

; Stats:
;
;     Total size (Code + Data) = 142 bytes
;     Code                     = 142 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 85
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

