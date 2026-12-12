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

; Stack ($0100-$01ff)
l0100   = $0100
l0101   = $0101
l0102   = $0102

; MOS entry points ($ffb3-$fff9)
OSWRCH  = $ffee

    .org $2000

pydis_start:
start:
    jsr sub_c2026                                                     ; 2000: 20 26 20     &
    .byte "Hello", 0                                                  ; 2003: 48 65 6c... Hel

    jsr sub_c2047                                                     ; 2009: 20 47 20     G
    .byte "World"                                                     ; 200c: 57 6f 72... Wor

    lda #1                                                            ; 2011: a9 01       ..
    jsr sub_c2066                                                     ; 2013: 20 66 20     f
    .byte $34, $12                                                    ; 2016: 34 12       4.

    jsr sub_c2076                                                     ; 2018: 20 76 20     v
    ldx #2                                                            ; 201b: a2 02       ..
    jsr sub_c2083                                                     ; 201d: 20 83 20     .
    .byte "Bad", 0                                                    ; 2020: 42 61 64... Bad
    .byte $ff, $ff                                                    ; 2024: ff ff       ..

sub_c2026:
    ; Uses the data after each JSR to it (found by following its code), and returns
    ; after it
    ; Pull l0071 and l0070 from the stack
    pla                                                               ; 2026: 68          h
    sta l0070                                                         ; 2027: 85 70       .p
    pla                                                               ; 2029: 68          h
    sta l0071                                                         ; 202a: 85 71       .q
    ldy #0                                                            ; 202c: a0 00       ..
loop_c202e:
    ; Increment l0070 (16 bits)
    inc l0070                                                         ; 202e: e6 70       .p
    bne c2034                                                         ; 2030: d0 02       ..
    inc l0071                                                         ; 2032: e6 71       .q
c2034:
    lda (l0070),y                                                     ; 2034: b1 70       .p  ; Offset Y=0
    beq c203e                                                         ; 2036: f0 06       ..
    jsr OSWRCH                                                        ; 2038: 20 ee ff     .. ; Write character A
    jmp loop_c202e                                                    ; 203b: 4c 2e 20    L.

c203e:
    ; Increment l0070 (16 bits)
    inc l0070                                                         ; 203e: e6 70       .p
    bne c2044                                                         ; 2040: d0 02       ..
    inc l0071                                                         ; 2042: e6 71       .q
c2044:
    jmp (l0070)                                                       ; 2044: 6c 70 00    lp.

sub_c2047:
    ; Uses the data after each JSR to it (found by following its code), and returns
    ; after it
    ; Pull l0071 and l0070 from the stack
    pla                                                               ; 2047: 68          h
    sta l0070                                                         ; 2048: 85 70       .p
    pla                                                               ; 204a: 68          h
    sta l0071                                                         ; 204b: 85 71       .q
    ; print message
    ldy #1                                                            ; 204d: a0 01       ..
loop_c204f:
    lda (l0070),y                                                     ; 204f: b1 70       .p
    bmi c2059                                                         ; 2051: 30 06       0.
    jsr OSWRCH                                                        ; 2053: 20 ee ff     .. ; Write character A
    iny                                                               ; 2056: c8          .
    bne loop_c204f                                                    ; 2057: d0 f6       ..
c2059:
    ; Add Y to l0070 (16 bits)
    tya                                                               ; 2059: 98          .
    clc                                                               ; 205a: 18          .
    adc l0070                                                         ; 205b: 65 70       ep
    sta l0070                                                         ; 205d: 85 70       .p
    bcc c2063                                                         ; 205f: 90 02       ..
    inc l0071                                                         ; 2061: e6 71       .q
c2063:
    jmp (l0070)                                                       ; 2063: 6c 70 00    lp.

sub_c2066:
    ; Uses the data after each JSR to it (found by following its code), and returns
    ; after it
    tsx                                                               ; 2066: ba          .
    ; Add 2 to l0101,X (16 bits)
    lda l0101,x                                                       ; 2067: bd 01 01    ...
    clc                                                               ; 206a: 18          .
    adc #2                                                            ; 206b: 69 02       i.
    sta l0101,x                                                       ; 206d: 9d 01 01    ...
    bcc return_1                                                      ; 2070: 90 03       ..
    inc l0102,x                                                       ; 2072: fe 02 01    ...
return_1:
    rts                                                               ; 2075: 60          `

sub_c2076:
    ; pull Y,X from the stack
    pla                                                               ; 2076: 68          h
    tax                                                               ; 2077: aa          .
    pla                                                               ; 2078: 68          h
    tay                                                               ; 2079: a8          .
    lda #0                                                            ; 207a: a9 00       ..
    sta l0071                                                         ; 207c: 85 71       .q
    ; push Y,X onto the stack
    tya                                                               ; 207e: 98          .
    pha                                                               ; 207f: 48          H
    txa                                                               ; 2080: 8a          .
    pha                                                               ; 2081: 48          H
    rts                                                               ; 2082: 60          `

sub_c2083:
    ; Uses the data after each JSR to it (found by following its code), and doesn't
    ; return
    ; Pull l0071 and l0070 from the stack
    pla                                                               ; 2083: 68          h
    sta l0070                                                         ; 2084: 85 70       .p
    pla                                                               ; 2086: 68          h
    sta l0071                                                         ; 2087: 85 71       .q
    ; Copy bytes of memory from (l0070)+1 to l0101, up to and including the first 0
    ldy #0                                                            ; 2089: a0 00       ..
loop_c208b:
    iny                                                               ; 208b: c8          .
    lda (l0070),y                                                     ; 208c: b1 70       .p
    sta l0101 - 1,y                                                   ; 208e: 99 00 01    ...
    bne loop_c208b                                                    ; 2091: d0 f8       ..
    sta l0100                                                         ; 2093: 8d 00 01    ... ; A=0
    jmp l0100                                                         ; 2096: 4c 00 01    L..

pydis_end:

.assert (l0101 - 1) = $0100, error, "Assertion failed: l0101 - 1 = $0100"

; Automatically generated labels:
;     c2034
;     c203e
;     c2044
;     c2059
;     c2063
;     l0070
;     l0071
;     l0100
;     l0101
;     l0102
;     loop_c202e
;     loop_c204f
;     loop_c208b
;     return_1
;     sub_c2026
;     sub_c2047
;     sub_c2066
;     sub_c2076
;     sub_c2083

; Stats:
;
;     Total size (Code + Data) = 153 bytes
;     Code                     = 134 bytes (88%)
;     Data                     = 19 bytes (12%)
;
;     Number of instructions   = 70
;     Number of data bytes     = 4 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 15 bytes
;     Number of strings        = 3

