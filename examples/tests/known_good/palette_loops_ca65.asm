; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Language workspace ($0400-$07ff)
ram_table   = $0700
l0708       = $0708

; Hardware ($fc00-$feff)
video_ula_palette   = $fe21

    .org $2000

pydis_start:
start:
    ldx #$0f                                                          ; 2000: a2 0f       ..
    ; Set 16 palette entries from the table at colours
loop_c2002:
    lda colours,x                                                     ; 2002: bd 56 20    .V
    sta video_ula_palette                                             ; 2005: 8d 21 fe    .!.
    dex                                                               ; 2008: ca          .
    bpl loop_c2002                                                    ; 2009: 10 f7       ..
    ldx #0                                                            ; 200b: a2 00       ..
    ; Set 4 palette entries from the table at four
loop_c200d:
    lda four,x                                                        ; 200d: bd 66 20    .f
    sta video_ula_palette                                             ; 2010: 8d 21 fe    .!.
    inx                                                               ; 2013: e8          .
    cpx #4                                                            ; 2014: e0 04       ..
    bne loop_c200d                                                    ; 2016: d0 f5       ..
    lda #7                                                            ; 2018: a9 07       ..
    clc                                                               ; 201a: 18          .
    ; Set palette entries 0 to 15 to physical colour 0 (black)
loop_c201b:
    sta video_ula_palette                                             ; 201b: 8d 21 fe    .!.
    adc #$10                                                          ; 201e: 69 10       i.
    bcc loop_c201b                                                    ; 2020: 90 f9       ..
    ldy #0                                                            ; 2022: a0 00       ..
    ; Set palette entries 0 to 7 to physical colour 0 (black), and entries 8 to 15 to physical colour 7 (white)
loop_c2024:
    tya                                                               ; 2024: 98          .
    asl                                                               ; 2025: 0a          .
    asl                                                               ; 2026: 0a          .
    asl                                                               ; 2027: 0a          .
    asl                                                               ; 2028: 0a          .
    cpy #8                                                            ; 2029: c0 08       ..
    bcc c2033                                                         ; 202b: 90 06       ..
    ora #7                                                            ; 202d: 09 07       ..
    eor #7                                                            ; 202f: 49 07       I.
    bcs c2035                                                         ; 2031: b0 02       ..  ; ALWAYS branch

c2033:
    ora #7                                                            ; 2033: 09 07       ..
c2035:
    sta video_ula_palette                                             ; 2035: 8d 21 fe    .!.
    iny                                                               ; 2038: c8          .
    cpy #$10                                                          ; 2039: c0 10       ..
    bne loop_c2024                                                    ; 203b: d0 e7       ..
    ldx #7                                                            ; 203d: a2 07       ..
    ; Set 8 palette entries from the table at ram_table
loop_c203f:
    lda ram_table,x                                                   ; 203f: bd 00 07    ...
    sta video_ula_palette                                             ; 2042: 8d 21 fe    .!.
    dex                                                               ; 2045: ca          .
    bpl loop_c203f                                                    ; 2046: 10 f7       ..
    ldx #7                                                            ; 2048: a2 07       ..
loop_c204a:
    lda l0708,x                                                       ; 204a: bd 08 07    ...
    eor #7                                                            ; 204d: 49 07       I.
    sta video_ula_palette                                             ; 204f: 8d 21 fe    .!.
    dex                                                               ; 2052: ca          .
    bpl loop_c204a                                                    ; 2053: 10 f5       ..
    rts                                                               ; 2055: 60          `

; A table of 16 bytes, indexed by X (0 to 15), read at $2002
colours:
    .byte 7                                                           ; 2056: 07          .   ; Set palette entry 0 to physical colour 0 (black)
    .byte $16                                                         ; 2057: 16          .   ; Set palette entry 1 to physical colour 1 (red)
    .byte $25                                                         ; 2058: 25          %   ; Set palette entry 2 to physical colour 2 (green)
    .byte $34                                                         ; 2059: 34          4   ; Set palette entry 3 to physical colour 3 (yellow)
    .byte $43                                                         ; 205a: 43          C   ; Set palette entry 4 to physical colour 4 (blue)
    .byte $52                                                         ; 205b: 52          R   ; Set palette entry 5 to physical colour 5 (magenta)
    .byte $61                                                         ; 205c: 61          a   ; Set palette entry 6 to physical colour 6 (cyan)
    .byte $70                                                         ; 205d: 70          p   ; Set palette entry 7 to physical colour 7 (white)
    .byte $87                                                         ; 205e: 87          .   ; Set palette entry 8 to physical colour 0 (black)
    .byte $96                                                         ; 205f: 96          .   ; Set palette entry 9 to physical colour 1 (red)
    .byte $a5                                                         ; 2060: a5          .   ; Set palette entry 10 to physical colour 2 (green)
    .byte $b4                                                         ; 2061: b4          .   ; Set palette entry 11 to physical colour 3 (yellow)
    .byte $c3                                                         ; 2062: c3          .   ; Set palette entry 12 to physical colour 4 (blue)
    .byte $d2                                                         ; 2063: d2          .   ; Set palette entry 13 to physical colour 5 (magenta)
    .byte $e1                                                         ; 2064: e1          .   ; Set palette entry 14 to physical colour 6 (cyan)
    .byte $f0                                                         ; 2065: f0          .   ; Set palette entry 15 to physical colour 7 (white)
; A table of 4 bytes, indexed by X (0 to 3), read at $200d
four:
    .byte 7                                                           ; 2066: 07          .   ; Set palette entry 0 to physical colour 0 (black)
    .byte $17                                                         ; 2067: 17          .   ; Set palette entry 1 to physical colour 0 (black)
    .byte $20                                                         ; 2068: 20              ; Set palette entry 2 to physical colour 7 (white)
    .byte $30                                                         ; 2069: 30          0   ; Set palette entry 3 to physical colour 7 (white)
pydis_end:


; Automatically generated labels:
;     c2033
;     c2035
;     l0708
;     loop_c2002
;     loop_c200d
;     loop_c201b
;     loop_c2024
;     loop_c203f
;     loop_c204a

; Stats:
;
;     Total size (Code + Data) = 106 bytes
;     Code                     = 86 bytes (81%)
;     Data                     = 20 bytes (19%)
;
;     Number of instructions   = 44
;     Number of data bytes     = 20 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

