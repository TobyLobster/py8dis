; Assemble with Merlin 32, which writes the program to the file DSK names
; (key_loops_merlin32), in the same folder ('.' is the macro folder, which
; Merlin 32 needs, though there are no macros):
;     merlin32 . key_loops_merlin32.asm

    typ $06
    dsk key_loops_merlin32

; Constants
inkey_key_space equ 157
inkey_key_x     equ 189
inkey_key_z     equ 158
osbyte_inkey    equ 129
osbyte_vsync    equ 19

; Memory locations

; Zero page ($00-$ff)
wanted  equ $70
choice  equ $71

; MOS entry points ($ffb3-$fff9)
OSRDCH  equ $ffe0
OSBYTE  equ $fff4

    org $2000

pydis_start
start
    ; Wait until 'K' or 'P' is typed (either case)
    jsr OSRDCH                                                        ; 2000: 20 e0 ff     .. ; Read a character from the current input stream
    and #$df                                                          ; 2003: 29 df       ).
    cmp #$4b ; 'K'                                                    ; 2005: c9 4b       .K
    beq c200d                                                         ; 2007: f0 04       ..
    cmp #$50 ; 'P'                                                    ; 2009: c9 50       .P
    bne start                                                         ; 200b: d0 f3       ..
    ; Wait until '1' to '4' is typed
c200d
    jsr OSRDCH                                                        ; 200d: 20 e0 ff     .. ; Read a character from the current input stream
    sec                                                               ; 2010: 38          8
    sbc #$31 ; '1'                                                    ; 2011: e9 31       .1
    cmp #4                                                            ; 2013: c9 04       ..
    bcs c200d                                                         ; 2015: b0 f6       ..
    sta choice                                                        ; 2017: 85 71       .q
    ; Wait until RETURN is typed
loop_c2019
    jsr OSRDCH                                                        ; 2019: 20 e0 ff     .. ; Read a character from the current input stream
    cmp #$0d                                                          ; 201c: c9 0d       ..  ; A=character read
    bne loop_c2019                                                    ; 201e: d0 f9       ..
    ; Wait until 'N', 'Y' or RETURN is typed
loop_c2020
    jsr OSRDCH                                                        ; 2020: 20 e0 ff     .. ; Read a character from the current input stream
    cmp #$59 ; 'Y'                                                    ; 2023: c9 59       .Y  ; A=character read
    beq c202f                                                         ; 2025: f0 08       ..
    cmp #$4e ; 'N'                                                    ; 2027: c9 4e       .N
    beq c202f                                                         ; 2029: f0 04       ..
    cmp #$0d                                                          ; 202b: c9 0d       ..
    bne loop_c2020                                                    ; 202d: d0 f1       ..
c202f
    jsr c2066                                                         ; 202f: 20 66 20     f
    ; Wait until the 'SPACE' key is pressed
loop_c2032
    lda #osbyte_inkey                                                 ; 2032: a9 81       ..
    ldx #inkey_key_space                                              ; 2034: a2 9d       ..  ; X=inkey key value
    ldy #$ff                                                          ; 2036: a0 ff       ..
    jsr OSBYTE                                                        ; 2038: 20 f4 ff     .. ; Is the 'SPACE' key pressed?
    cpx #$ff                                                          ; 203b: e0 ff       ..  ; X and Y contain $ff if the key is pressed
    bne loop_c2032                                                    ; 203d: d0 f3       ..
    ; Wait until the 'Z' or 'X' key is pressed
loop_c203f
    ldx #inkey_key_z                                                  ; 203f: a2 9e       ..  ; X=inkey key value
    jsr sub_c206e                                                     ; 2041: 20 6e 20     n  ; Is the 'Z' key pressed?
    beq c204d                                                         ; 2044: f0 07       ..
    ldx #inkey_key_x                                                  ; 2046: a2 bd       ..  ; X=inkey key value
    jsr sub_c206e                                                     ; 2048: 20 6e 20     n  ; Is the 'X' key pressed?
    bne loop_c203f                                                    ; 204b: d0 f2       ..
    ; Wait until the 'SPACE' key is pressed
c204d
    lda #osbyte_vsync                                                 ; 204d: a9 13       ..
    jsr OSBYTE                                                        ; 204f: 20 f4 ff     .. ; Wait for vertical sync
    ldx #inkey_key_space                                              ; 2052: a2 9d       ..  ; X=inkey key value
    jsr sub_c206e                                                     ; 2054: 20 6e 20     n  ; Is the 'SPACE' key pressed?
    bne c204d                                                         ; 2057: d0 f4       ..
loop_c2059
    jsr OSRDCH                                                        ; 2059: 20 e0 ff     .. ; Read a character from the current input stream
    cmp wanted                                                        ; 205c: c5 70       .p  ; A=character read
    bne loop_c2059                                                    ; 205e: d0 f9       ..
loop_c2060
    jsr OSRDCH                                                        ; 2060: 20 e0 ff     .. ; Read a character from the current input stream
    bcs loop_c2060                                                    ; 2063: b0 fb       ..
    rts                                                               ; 2065: 60          `

c2066
    ; Wait until SPACE is typed
    jsr OSRDCH                                                        ; 2066: 20 e0 ff     .. ; Read a character from the current input stream
    cmp #$20 ; ' '                                                    ; 2069: c9 20       .   ; A=character read
    bne c2066                                                         ; 206b: d0 f9       ..
    rts                                                               ; 206d: 60          `

sub_c206e
    lda #osbyte_inkey                                                 ; 206e: a9 81       ..
    ldy #$ff                                                          ; 2070: a0 ff       ..
    jsr OSBYTE                                                        ; 2072: 20 f4 ff     .. ; Read a specific key (or read machine type)
    cpx #$ff                                                          ; 2075: e0 ff       ..
    rts                                                               ; 2077: 60          `

pydis_end


; Automatically generated labels:
;     c200d
;     c202f
;     c204d
;     c2066
;     loop_c2019
;     loop_c2020
;     loop_c2032
;     loop_c203f
;     loop_c2059
;     loop_c2060
;     sub_c206e

; Stats:
;
;     Total size (Code + Data) = 120 bytes
;     Code                     = 120 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 55
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0
