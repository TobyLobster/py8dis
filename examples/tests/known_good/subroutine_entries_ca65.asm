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
l0073   = $0073
l0074   = $0074
l0075   = $0075
l0076   = $0076
l0077   = $0077
l0078   = $0078
l0079   = $0079
l007a   = $007a
l007b   = $007b
l007c   = $007c
l007d   = $007d
l007e   = $007e
l007f   = $007f
l0080   = $0080
l0081   = $0081
l0082   = $0082

; Stack ($0100-$01ff)
l0102   = $0102

; Other
l1000   = $1000

    .org $2000

pydis_start:
start:
    ldy #0                                                            ; 2000: a0 00       ..  A:-- X:-- Y:00 n---Z-
    lda #1                                                            ; 2002: a9 01       ..  A:01 X:-- Y:00 n---z-
    jsr sub_c2061                                                     ; 2004: 20 61 20     a  A:-- X:-- Y:00 ------ [76]:00
    ldy #0                                                            ; 2007: a0 00       ..  A:-- X:-- Y:00 n---Z- [76]:00
    lda #2                                                            ; 2009: a9 02       ..  A:02 X:-- Y:00 n---z- [76]:00
    jsr sub_c2061                                                     ; 200b: 20 61 20     a  A:-- X:-- Y:00 ------ [76]:00
    ldx l0070                                                         ; 200e: a6 70       .p  A:-- X:-- Y:00 ------ [76]:00
    cpx #$0a                                                          ; 2010: e0 0a       ..  A:-- X:-- Y:00 ----?? [76]:00
    bcs c2017                                                         ; 2012: b0 03       ..  A:-- X:0- Y:00 ----zc [76]:00
    jsr sub_c2069                                                     ; 2014: 20 69 20     i  A:-- X:0- Y:00 ------ [76]:00
; $2017 referenced 1 time by $2012
c2017:
    clc                                                               ; 2017: 18          .   A:-- X:-- Y:00 -----c [76]:00
    jsr in_table                                                      ; 2018: 20 6f 20     o  A:-- X:-- Y:00 -----c [76]:00
    ldx #5                                                            ; 201b: a2 05       ..  A:-- X:05 Y:00 n---zc [76]:00
    jsr declared                                                      ; 201d: 20 74 20     t  A:-- X:05 Y:00 n---zc [76]:00
    ldx #1                                                            ; 2020: a2 01       ..  A:-- X:01 Y:00 n---zc [76]:00
    lda #2                                                            ; 2022: a9 02       ..  A:02 X:01 Y:00 n---zc [76]:00
    jsr sub_c2077                                                     ; 2024: 20 77 20     w  A:02 X:01 Y:00 -----c [76]:00
    ldx #3                                                            ; 2027: a2 03       ..  A:02 X:03 Y:00 n---zc [76]:00
    jsr sub_c207e                                                     ; 2029: 20 7e 20     ~  A:03 X:03 Y:00 n---zc [76]:00
    sta l0071                                                         ; 202c: 85 71       .q  A:03 X:03 Y:00 n---zc [71]:03 [76]:00 ; A=3
    lda #4                                                            ; 202e: a9 04       ..  A:04 X:03 Y:00 n---zc [71]:03 [76]:00
    ldy #5                                                            ; 2030: a0 05       ..  A:04 X:03 Y:05 n---zc [71]:03 [76]:00
    jsr sub_c2080                                                     ; 2032: 20 80 20     .  A:04 X:03 Y:05 -----c [71]:03 [76]:00 [7e]:05
    ldx #7                                                            ; 2035: a2 07       ..  A:04 X:07 Y:05 n---zc [71]:03 [76]:00 [7e]:05
    ldy #8                                                            ; 2037: a0 08       ..  A:04 X:07 Y:08 n---zc [71]:03 [76]:00 [7e]:05
    jsr sub_c208b                                                     ; 2039: 20 8b 20     .  A:-- X:07 Y:08 -----c [71]:03 [76]:00 [7e]:05
    jmp c203f                                                         ; 203c: 4c 3f 20    L?  A:-- X:-- Y:-- ------

; $203f referenced 1 time by $203c
c203f:
    stx l0073                                                         ; 203f: 86 73       .s  A:-- X:07 Y:08 -----c [71]:03 [73]:07 [76]:00 [7e]:05 ; X=7
    beq c2047                                                         ; 2041: f0 04       ..  A:-- X:07 Y:08 ----zc [71]:03 [73]:07 [76]:00 [7e]:05
    lda #0                                                            ; 2043: a9 00       ..  A:00 X:07 Y:08 n---Zc [71]:03 [73]:07 [76]:00 [7e]:05
    beq c2049                                                         ; 2045: f0 02       ..  A:-- X:-- Y:-- ------ ; ALWAYS branch

; $2047 referenced 1 time by $2041
c2047:
    sty l0074                                                         ; 2047: 84 74       .t  A:00 X:07 Y:08 n---Zc [71]:03 [73]:07 [74]:08 [76]:00 [7e]:05 ; Y=8
; $2049 referenced 1 time by $2045
c2049:
    ldx #9                                                            ; 2049: a2 09       ..  A:00 X:09 Y:08 n---zc [71]:03 [73]:07 [76]:00 [7e]:05
    jsr sub_c208e                                                     ; 204b: 20 8e 20     .  A:00 X:09 Y:08 n---Zc [71]:03 [73]:07 [76]:00 [7e]:05
    stx l0075                                                         ; 204e: 86 75       .u  A:00 X:09 Y:08 n---Zc [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05
    lda #$41 ; 'A'                                                    ; 2050: a9 41       .A  A:41 X:09 Y:08 n---zc [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05
    sec                                                               ; 2052: 38          8   A:41 X:09 Y:08 n---zC [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05
    jsr sub_c2095                                                     ; 2053: 20 95 20     .  A:41 X:09 Y:08 n---zC [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05
    bcc c2059                                                         ; 2056: 90 01       ..  A:41 X:09 Y:08 n---zC [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05
    nop                                                               ; 2058: ea          .   A:41 X:09 Y:08 n---zC [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05
; $2059 referenced 1 time by $2056
c2059:
    jsr sub_c20a8                                                     ; 2059: 20 a8 20     .  A:00 X:09 Y:08 n---ZC [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05 [82]:00
    lda #0                                                            ; 205c: a9 00       ..  A:00 X:09 Y:08 n---ZC [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05 [82]:00
    tax                                                               ; 205e: aa          .   A:00 X:00 Y:08 n---ZC [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05 [82]:00 ; X=0
    tay                                                               ; 205f: a8          .   A:00 X:00 Y:00 n---ZC [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05 [82]:00 ; Y=0
    rts                                                               ; 2060: 60          `   A:-- X:-- Y:-- ------

; $2061 referenced 2 times by $2004, $200b
sub_c2061:
    ; On Entry:
    ;     A: 1 or 2
    ;     Y: 0
    ; 
    ; Used on entry:
    ;     A: $2064 adc
    ;     Y: $2061 sty
    sty l0076                                                         ; 2061: 84 76       .v  A:0- X:-- Y:00 n---z- [76]:00 ; Y=0
    clc                                                               ; 2063: 18          .   A:0- X:-- Y:00 n---zc [76]:00
    adc #$30 ; '0'                                                    ; 2064: 69 30       i0  A:-- X:-- Y:00 ------ [76]:00
    sta l0077                                                         ; 2066: 85 77       .w  A:-- X:-- Y:00 ------ [76]:00
    rts                                                               ; 2068: 60          `   A:-- X:-- Y:-- ------

; $2069 referenced 1 time by $2014
sub_c2069:
    ; On Entry:
    ;     X: 0 to 9
    ;     C: clear
    ; 
    ; Used on entry:
    ;     X: $206a adc
    ;     C: $206a adc
    txa                                                               ; 2069: 8a          .   A:0- X:0- Y:00 n----c [76]:00
    adc #1                                                            ; 206a: 69 01       i.  A:-- X:0- Y:00 ------ [76]:00
    sta l0078                                                         ; 206c: 85 78       .x  A:-- X:0- Y:00 ------ [76]:00
    rts                                                               ; 206e: 60          `   A:-- X:-- Y:-- ------

; $206f referenced 1 time by $2018
in_table:
    ; On Entry:
    ;     C is an input
    ;     l0079 is an input
    ; 
    ; Used on entry:
    ;     C: $206f bcc
    ;     l0079: $2071 inc
    bcc return_1                                                      ; 206f: 90 02       ..  A:-- X:-- Y:-- -----C
    inc l0079                                                         ; 2071: e6 79       .y  A:-- X:-- Y:-- -----C
; $2073 referenced 1 time by $206f
return_1:
    rts                                                               ; 2073: 60          `   A:-- X:-- Y:-- ------

; $2074 referenced 1 time by $201d
declared:
    ; On Entry:
    ;     X is an input
    ; 
    ; Used on entry:
    ;     X: $2074 stx
    stx l007a                                                         ; 2074: 86 7a       .z  A:-- X:-- Y:-- ------
    rts                                                               ; 2076: 60          `   A:-- X:-- Y:-- ------

; $2077 referenced 1 time by $2024
sub_c2077:
    ; On Entry:
    ;     X: 1
    ;     l007b is an input
    ; 
    ; Used on entry:
    ;     X: $207b stx
    ;     l007b: $2079 bvc
    bit l007b                                                         ; 2077: 24 7b       ${  A:02 X:01 Y:00 -----c [76]:00
    bvc return_2                                                      ; 2079: 50 02       P.  A:02 X:01 Y:00 -V---c [76]:00
    stx l007c                                                         ; 207b: 86 7c       .|  A:02 X:01 Y:00 -V---c [76]:00 [7c]:01 ; X=1
; $207d referenced 1 time by $2079
return_2:
    rts                                                               ; 207d: 60          `   A:-- X:-- Y:-- ------

; $207e referenced 1 time by $2029
sub_c207e:
    ; On Entry:
    ;     X: 3
    ; On Exit:
    ;     A: 3
    ; 
    ; Used on entry:
    ;     X: $207f rts -> $202c sta
    ; Used after the calls (call -> use):
    ;     A: $2029 -> $202c sta
    txa                                                               ; 207e: 8a          .   A:03 X:03 Y:00 n---zc [76]:00 ; A=3
    rts                                                               ; 207f: 60          `   A:-- X:-- Y:-- ------

; $2080 referenced 1 time by $2032
sub_c2080:
    ; On Entry:
    ;     Y: 5
    ;     l007d is an input
    ; 
    ; Used on entry:
    ;     Y: $2087 sty
    ;     l007d: $2083 ora
    pha                                                               ; 2080: 48          H   A:04 X:03 Y:05 n---zc [71]:03 [76]:00
    lda l007d                                                         ; 2081: a5 7d       .}  A:-- X:03 Y:05 -----c [71]:03 [76]:00
    ora #1                                                            ; 2083: 09 01       ..  A:-- X:03 Y:05 ----zc [71]:03 [76]:00
    sta l007d                                                         ; 2085: 85 7d       .}  A:-- X:03 Y:05 ----zc [71]:03 [76]:00
    sty l007e                                                         ; 2087: 84 7e       .~  A:-- X:03 Y:05 ----zc [71]:03 [76]:00 [7e]:05 ; Y=5
    pla                                                               ; 2089: 68          h   A:-- X:03 Y:05 -----c [71]:03 [76]:00 [7e]:05
    rts                                                               ; 208a: 60          `   A:-- X:-- Y:-- ------

; $208b referenced 1 time by $2039
sub_c208b:
    ; On Entry:
    ;     l007f is an input
    ; On Exit:
    ;     X and Y are preserved
    ; 
    ; Used on entry:
    ;     l007f: $208d rts -> $2041 beq
    ; Used after the calls (call -> use):
    ;     X: $2039 -> $203f stx
    ;     Y: $2039 -> $2047 sty
    lda l007f                                                         ; 208b: a5 7f       ..  A:-- X:07 Y:08 -----c [71]:03 [76]:00 [7e]:05
    rts                                                               ; 208d: 60          `   A:-- X:-- Y:-- ------

; $208e referenced 1 time by $204b
sub_c208e:
    ; On Exit:
    ;     X is preserved
    ; 
    ; Used after the calls (call -> use):
    ;     X: $204b -> $204e stx
    jsr sub_c2092                                                     ; 208e: 20 92 20     .  A:00 X:09 Y:08 n---Zc [71]:03 [73]:07 [76]:00 [7e]:05
    rts                                                               ; 2091: 60          `   A:-- X:-- Y:-- ------

; $2092 referenced 1 time by $208e
sub_c2092:
    ; On Exit:
    ;     X is preserved
    ; 
    ; Used after the calls (call -> use):
    ;     X: $208e -> $2091 rts -> $204e stx
    lda #0                                                            ; 2092: a9 00       ..  A:00 X:09 Y:08 n---Zc [71]:03 [73]:07 [76]:00 [7e]:05
    rts                                                               ; 2094: 60          `   A:-- X:-- Y:-- ------

; $2095 referenced 1 time by $2053
sub_c2095:
    ; On Entry:
    ;     A: $41
    ; On Exit:
    ;     C is preserved
    ; 
    ; Used on entry:
    ;     A: $209d sta
    ; Used after the calls (call -> use):
    ;     C: $2053 -> $2056 bcc
    ; push flags,A,X onto the stack
    php                                                               ; 2095: 08          .   A:41 X:09 Y:08 n---zC [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05
    pha                                                               ; 2096: 48          H   A:41 X:09 Y:08 n---zC [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05
    txa                                                               ; 2097: 8a          .   A:09 X:09 Y:08 n---zC [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05 ; A=9
    pha                                                               ; 2098: 48          H   A:09 X:09 Y:08 n---zC [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05
    tsx                                                               ; 2099: ba          .   A:09 X:-- Y:08 -----C [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05
    lda l0102,x                                                       ; 209a: bd 02 01    ... A:-- X:-- Y:08 -----C [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05
    sta l0080                                                         ; 209d: 85 80       ..  A:-- X:-- Y:08 -----C [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05
    lda #$40 ; '@'                                                    ; 209f: a9 40       .@  A:40 X:-- Y:08 n---zC [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05
    ora l1000,x                                                       ; 20a1: 1d 00 10    ... A:-- X:-- Y:08 ----zC [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05
    sta l0081                                                         ; 20a4: 85 81       ..  A:-- X:-- Y:08 ----zC [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05
    bne c20ad                                                         ; 20a6: d0 05       ..  A:-- X:-- Y:-- ------ ; ALWAYS branch

; $20a8 referenced 1 time by $2059
sub_c20a8:
    lda #0                                                            ; 20a8: a9 00       ..  A:00 X:09 Y:08 n---ZC [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05
    sta l0082                                                         ; 20aa: 85 82       ..  A:00 X:09 Y:08 n---ZC [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05 [82]:00
    rts                                                               ; 20ac: 60          `   A:-- X:-- Y:-- ------

; $20ad referenced 1 time by $20a6
c20ad:
    ; pull flags,A,X from the stack
    pla                                                               ; 20ad: 68          h   A:-- X:-- Y:08 -----C [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05
    tax                                                               ; 20ae: aa          .   A:-- X:-- Y:08 -----C [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05
    pla                                                               ; 20af: 68          h   A:-- X:-- Y:08 -----C [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05
    plp                                                               ; 20b0: 28          (   A:-- X:-- Y:08 ------ [71]:03 [73]:07 [75]:09 [76]:00 [7e]:05
    rts                                                               ; 20b1: 60          `   A:-- X:-- Y:-- ------

    .word in_table                                                    ; 20b2: 6f 20       o
pydis_end:

.assert (in_table) = $206f, error, "Assertion failed: in_table = $206f"

; Label references by decreasing frequency:
;     l007d:       2
;     sub_c2061:   2
;     c2017:       1
;     c203f:       1
;     c2047:       1
;     c2049:       1
;     c2059:       1
;     c20ad:       1
;     declared:    1
;     in_table:    1
;     l0070:       1
;     l0071:       1
;     l0073:       1
;     l0074:       1
;     l0075:       1
;     l0076:       1
;     l0077:       1
;     l0078:       1
;     l0079:       1
;     l007a:       1
;     l007b:       1
;     l007c:       1
;     l007e:       1
;     l007f:       1
;     l0080:       1
;     l0081:       1
;     l0082:       1
;     l0102:       1
;     l1000:       1
;     return_1:    1
;     return_2:    1
;     sub_c2069:   1
;     sub_c2077:   1
;     sub_c207e:   1
;     sub_c2080:   1
;     sub_c208b:   1
;     sub_c208e:   1
;     sub_c2092:   1
;     sub_c2095:   1
;     sub_c20a8:   1

; Automatically generated labels:
;     c2017
;     c203f
;     c2047
;     c2049
;     c2059
;     c20ad
;     l0070
;     l0071
;     l0073
;     l0074
;     l0075
;     l0076
;     l0077
;     l0078
;     l0079
;     l007a
;     l007b
;     l007c
;     l007d
;     l007e
;     l007f
;     l0080
;     l0081
;     l0082
;     l0102
;     l1000
;     return_1
;     return_2
;     sub_c2061
;     sub_c2069
;     sub_c2077
;     sub_c207e
;     sub_c2080
;     sub_c208b
;     sub_c208e
;     sub_c2092
;     sub_c2095
;     sub_c20a8

; Stats:
;
;     Total size (Code + Data) = 180 bytes
;     Code                     = 178 bytes (99%)
;     Data                     = 2 bytes (1%)
;
;     Number of instructions   = 97
;     Number of data bytes     = 0 bytes
;     Number of data words     = 2 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

