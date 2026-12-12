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
l0080   = $0080
l0081   = $0081

; OS vectors ($0200-$0235)
ind1v   = $0230

; MOS entry points ($ffb3-$fff9)
OSWRCH  = $ffee

    .org $2000

pydis_start:
start:
    ldx #3                                                            ; 2000: a2 03       ..  A:-- X:03 Y:-- n---z-
    lda l0070                                                         ; 2002: a5 70       .p  A:-- X:03 Y:-- ------
    jsr sub_c2025                                                     ; 2004: 20 25 20     %  A:-- X:03 Y:-- ----zc
    stx l0071                                                         ; 2007: 86 71       .q  A:-- X:03 Y:-- ----zc [71]:03
    bcc c200c                                                         ; 2009: 90 01       ..  A:-- X:-- Y:-- ------ ; ALWAYS branch

    nop                                                               ; 200b: ea          .   A:-- X:-- Y:-- ------
; $200c referenced 1 time by $2009
c200c:
    ldx #5                                                            ; 200c: a2 05       ..  A:-- X:05 Y:-- n---z-
    lda #$41 ; 'A'                                                    ; 200e: a9 41       .A  A:41 X:05 Y:-- n---z-
    jsr sub_c2035                                                     ; 2010: 20 35 20     5  A:61 X:05 Y:-- --d---
    stx l0072                                                         ; 2013: 86 72       .r  A:61 X:05 Y:-- --d--- [72]:05
    jsr sub_c203a                                                     ; 2015: 20 3a 20     :  A:-- X:-- Y:09 n---z-
    sty l0073                                                         ; 2018: 84 73       .s  A:-- X:-- Y:09 n---z- [73]:09 ; Y=9
    jsr sub_c2043                                                     ; 201a: 20 43 20     C  A:-- X:-- Y:04 n---z-
    sty l0074                                                         ; 201d: 84 74       .t  A:-- X:-- Y:04 n---z- [74]:04 ; Y=4
    jsr sub_c204f                                                     ; 201f: 20 4f 20     O  A:-- X:02 Y:04 n---z- [74]:04
    stx l0076                                                         ; 2022: 86 76       .v  A:-- X:02 Y:04 n---z- [74]:04 [76]:02 ; X=2
    rts                                                               ; 2024: 60          `   A:-- X:-- Y:-- ------

; $2025 referenced 1 time by $2004
sub_c2025:
    ; On Entry:
    ;     A is an input
    ; On Exit:
    ;     C: clear
    ;     X is preserved
    ; 
    ; Used on entry:
    ;     A: $2025 cmp
    ; Used after the calls (call -> use):
    ;     C: $2004 -> $2009 bcc
    ;     X: $2004 -> $2007 stx
    cmp #$0a                                                          ; 2025: c9 0a       ..  A:-- X:03 Y:-- ----??
    bcc c2033                                                         ; 2027: 90 0a       ..  A:-- X:03 Y:-- ----?C
    brk                                                               ; 2029: 00          .   A:-- X:-- Y:-- ------

    .byte 1                                                           ; 202a: 01          .
    .byte "Too big"                                                   ; 202b: 54 6f 6f... Too
    .byte 0                                                           ; 2032: 00          .

; $2033 referenced 1 time by $2027
c2033:
    clc                                                               ; 2033: 18          .   A:0- X:03 Y:-- ----zc ; Redundant instruction?
    rts                                                               ; 2034: 60          `   A:-- X:-- Y:-- ------

; $2035 referenced 1 time by $2010
sub_c2035:
    ; On Entry:
    ;     A: $41
    ; On Exit:
    ;     X is preserved
    ; 
    ; Used on entry:
    ;     A: $2035 ora
    ; Used after the calls (call -> use):
    ;     X: $2010 -> $2013 stx
    ora #$20 ; ' '                                                    ; 2035: 09 20       .   A:61 X:05 Y:-- n---z- ; A=$61
    jmp OSWRCH                                                        ; 2037: 4c ee ff    L.. A:-- X:-- Y:-- ------ ; Write character 97

; $203a referenced 1 time by $2015
sub_c203a:
    ; On Exit:
    ;     Y: 9
    ; 
    ; Used after the calls (call -> use):
    ;     Y: $2015 -> $2018 sty
    jsr sub_c2040                                                     ; 203a: 20 40 20     @  A:-- X:-- Y:-- ------
    ldy #9                                                            ; 203d: a0 09       ..  A:-- X:-- Y:09 n---z-
    rts                                                               ; 203f: 60          `   A:-- X:-- Y:-- ------

; $2040 referenced 1 time by $203a
sub_c2040:
    jmp (ind1v)                                                       ; 2040: 6c 30 02    l0. A:-- X:-- Y:-- ------

; $2043 referenced 1 time by $201a
sub_c2043:
    ; On Exit:
    ;     Y: 4
    ; 
    ; Used after the calls (call -> use):
    ;     Y: $201a -> $201d sty
    jsr print_inline                                                  ; 2043: 20 59 20     Y  A:-- X:-- Y:-- ------
    .byte "Hello", 0                                                  ; 2046: 48 65 6c... Hel

    ldy #4                                                            ; 204c: a0 04       ..  A:-- X:-- Y:04 n---z-
    rts                                                               ; 204e: 60          `   A:-- X:-- Y:-- ------

; $204f referenced 1 time by $201f
sub_c204f:
    ; On Entry:
    ;     l0075 is an input
    ; On Exit:
    ;     X: 2
    ; 
    ; Used on entry:
    ;     l0075: $2051 bne
    ; Used after the calls (call -> use):
    ;     X: $201f -> $2022 stx
    lda l0075                                                         ; 204f: a5 75       .u  A:-- X:-- Y:04 ------ [74]:04
    bne c2056                                                         ; 2051: d0 03       ..  A:00 X:-- Y:04 n---Z- [74]:04
    jsr fatal                                                         ; 2053: 20 78 20     x  A:-- X:-- Y:-- ------
; $2056 referenced 1 time by $2051
c2056:
    ldx #2                                                            ; 2056: a2 02       ..  A:-- X:02 Y:04 n---z- [74]:04
    rts                                                               ; 2058: 60          `   A:-- X:-- Y:-- ------

; $2059 referenced 1 time by $2043
print_inline:
    ; Pull l0081 and l0080 from the stack
    pla                                                               ; 2059: 68          h   A:-- X:-- Y:-- ------
    sta l0080                                                         ; 205a: 85 80       ..  A:-- X:-- Y:-- ------
    pla                                                               ; 205c: 68          h   A:-- X:-- Y:-- ------
    sta l0081                                                         ; 205d: 85 81       ..  A:-- X:-- Y:-- ------
    ldy #0                                                            ; 205f: a0 00       ..  A:-- X:-- Y:00 n---Z-
; $2061 referenced 1 time by $206e
loop_c2061:
    ; Increment l0080 (16 bits)
    inc l0080                                                         ; 2061: e6 80       ..  A:-- X:-- Y:00 ------
    bne c2067                                                         ; 2063: d0 02       ..  A:-- X:-- Y:00 ----Z-
    inc l0081                                                         ; 2065: e6 81       ..  A:-- X:-- Y:00 ------
; $2067 referenced 1 time by $2063
c2067:
    lda (l0080),y                                                     ; 2067: b1 80       ..  A:-- X:-- Y:00 ------ ; Offset Y=0
    beq c2071                                                         ; 2069: f0 06       ..  A:-- X:-- Y:00 ----z-
    jsr OSWRCH                                                        ; 206b: 20 ee ff     .. A:-- X:-- Y:00 --d--- ; Write character A
    jmp loop_c2061                                                    ; 206e: 4c 61 20    La  A:-- X:-- Y:-- ------

; $2071 referenced 1 time by $2069
c2071:
    ; Push l0081 and l0080 onto the stack
    lda l0081                                                         ; 2071: a5 81       ..  A:-- X:-- Y:00 ------
    pha                                                               ; 2073: 48          H   A:-- X:-- Y:00 ------
    lda l0080                                                         ; 2074: a5 80       ..  A:-- X:-- Y:00 ------
    pha                                                               ; 2076: 48          H   A:-- X:-- Y:00 ------
    rts                                                               ; 2077: 60          `   A:-- X:-- Y:-- ------

; $2078 referenced 1 time by $2053
fatal:
    lda #0                                                            ; 2078: a9 00       ..  A:00 X:-- Y:-- n---Z-
    sta l0077                                                         ; 207a: 85 77       .w  A:00 X:-- Y:-- n---Z- [77]:00
; $207c referenced 1 time by $207c
loop_c207c:
    ; Loop forever
    jmp loop_c207c                                                    ; 207c: 4c 7c 20    L|  A:-- X:-- Y:-- ------

pydis_end:


; Label references by decreasing frequency:
;     l0080:          4
;     l0081:          3
;     OSWRCH:         2
;     c200c:          1
;     c2033:          1
;     c2056:          1
;     c2067:          1
;     c2071:          1
;     fatal:          1
;     ind1v:          1
;     l0070:          1
;     l0071:          1
;     l0072:          1
;     l0073:          1
;     l0074:          1
;     l0075:          1
;     l0076:          1
;     l0077:          1
;     loop_c2061:     1
;     loop_c207c:     1
;     print_inline:   1
;     sub_c2025:      1
;     sub_c2035:      1
;     sub_c203a:      1
;     sub_c2040:      1
;     sub_c2043:      1
;     sub_c204f:      1

; Automatically generated labels:
;     c200c
;     c2033
;     c2056
;     c2067
;     c2071
;     l0070
;     l0071
;     l0072
;     l0073
;     l0074
;     l0075
;     l0076
;     l0077
;     l0080
;     l0081
;     loop_c2061
;     loop_c207c
;     sub_c2025
;     sub_c2035
;     sub_c203a
;     sub_c2040
;     sub_c2043
;     sub_c204f

; Stats:
;
;     Total size (Code + Data) = 127 bytes
;     Code                     = 112 bytes (88%)
;     Data                     = 15 bytes (12%)
;
;     Number of instructions   = 56
;     Number of data bytes     = 2 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 13 bytes
;     Number of strings        = 2

