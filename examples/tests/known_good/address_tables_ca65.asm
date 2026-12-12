; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
ptr     = $0070
l0071   = $0071
ptr2    = $0072
l0073   = $0073
which   = $0074

; User memory ($0e00-$7fff)
l3000   = $3000

; MOS entry points ($ffb3-$fff9)
OSWRCH  = $ffee

; 6502 vectors ($fffa-$ffff)
lffff   = $ffff

    .org $2000

pydis_start:
start:
    lda which                                                         ; 2000: a5 74       .t
    and #3                                                            ; 2002: 29 03       ).
    tax                                                               ; 2004: aa          .
    ; Set ptr to the address at messages_lo+X (low byte) and messages_hi+X (high byte)
    lda messages_lo,x                                                 ; 2005: bd 87 20    ..
    sta ptr                                                           ; 2008: 85 70       .p
    lda messages_hi,x                                                 ; 200a: bd 8a 20    ..
    sta l0071                                                         ; 200d: 85 71       .q
    ; Print the string at the address in ptr, up to a 0
    ; Set Y to the length of the string at the address in ptr (up to a 0)
    jsr print_string                                                  ; 200f: 20 70 20     p
    lda which                                                         ; 2012: a5 74       .t
    asl                                                               ; 2014: 0a          .
    tax                                                               ; 2015: aa          .
    ; Set ptr2 to the address at sprites+X
    lda sprites,x                                                     ; 2016: bd 8d 20    ..
    sta ptr2                                                          ; 2019: 85 72       .r
    lda l208e,x                                                       ; 201b: bd 8e 20    ..
    sta l0073                                                         ; 201e: 85 73       .s
    jsr sub_c207d                                                     ; 2020: 20 7d 20     }
    lda which                                                         ; 2023: a5 74       .t
    asl                                                               ; 2025: 0a          .
    tay                                                               ; 2026: a8          .
    ; Set ptr2 to the address at levels+Y
    lda levels,y                                                      ; 2027: b9 9d 20    ..
    sta ptr2                                                          ; 202a: 85 72       .r
    lda l209e,y                                                       ; 202c: b9 9e 20    ..
    sta l0073                                                         ; 202f: 85 73       .s
    jsr sub_c207d                                                     ; 2031: 20 7d 20     }
    lda which                                                         ; 2034: a5 74       .t
    asl                                                               ; 2036: 0a          .
    tax                                                               ; 2037: aa          .
    ; Set l2047 to the address at sprites+X
    lda sprites,x                                                     ; 2038: bd 8d 20    ..
    sta l2047                                                         ; 203b: 8d 47 20    .G
    lda l208e,x                                                       ; 203e: bd 8e 20    ..
    sta l2048                                                         ; 2041: 8d 48 20    .H
    ; Copy 8 bytes of memory from (l2047) to l3000
    ldx #7                                                            ; 2044: a2 07       ..
loop_c2046:
l2047 = loop_c2046+1
l2048 = loop_c2046+2
    lda lffff,x                                                       ; 2046: bd ff ff    ...
    sta l3000,x                                                       ; 2049: 9d 00 30    ..0
    dex                                                               ; 204c: ca          .
    bpl loop_c2046                                                    ; 204d: 10 f7       ..
    ldx which                                                         ; 204f: a6 74       .t
    ; Set ptr2 to the address at messages_lo+X (low byte) and messages_hi+X (high byte)
    lda messages_lo,x                                                 ; 2051: bd 87 20    ..
    sta ptr2                                                          ; 2054: 85 72       .r
    lda messages_hi,x                                                 ; 2056: bd 8a 20    ..
    sta l0073                                                         ; 2059: 85 73       .s
    jsr sub_c207d                                                     ; 205b: 20 7d 20     }
    lda which                                                         ; 205e: a5 74       .t
    asl                                                               ; 2060: 0a          .
    tax                                                               ; 2061: aa          .
    ; Set ptr to the address at rows+X
    lda rows,x                                                        ; 2062: bd a5 20    ..
    sta ptr                                                           ; 2065: 85 70       .p
    lda l20a6,x                                                       ; 2067: bd a6 20    ..
    sta l0071                                                         ; 206a: 85 71       .q
    jsr sub_c207d                                                     ; 206c: 20 7d 20     }
    rts                                                               ; 206f: 60          `

print_string:
    ; On Entry:
    ;     ptr and ptr+1 are inputs
    ; Print the string at the address in ptr, up to a 0
    ; Set Y to the length of the string at the address in ptr (up to a 0)
    ; print message
    ldy #0                                                            ; 2070: a0 00       ..
loop_c2072:
    lda (ptr),y                                                       ; 2072: b1 70       .p
    beq return_1                                                      ; 2074: f0 06       ..
    jsr OSWRCH                                                        ; 2076: 20 ee ff     .. ; Write character A
    iny                                                               ; 2079: c8          .
    bne loop_c2072                                                    ; 207a: d0 f6       ..
return_1:
    rts                                                               ; 207c: 60          `

sub_c207d:
    ; On Entry:
    ;     ptr, ptr+1, ptr2 and ptr2+1 are inputs
    ldy #7                                                            ; 207d: a0 07       ..
    ; Copy 8 bytes of memory from (ptr2) to (ptr)
loop_c207f:
    lda (ptr2),y                                                      ; 207f: b1 72       .r
    sta (ptr),y                                                       ; 2081: 91 70       .p
    dey                                                               ; 2083: 88          .
    bpl loop_c207f                                                    ; 2084: 10 f9       ..
    rts                                                               ; 2086: 60          `

; The low bytes of a table of 3 pointers (loaded at $2005; as many as point into the program)
messages_lo:
    .byte <l20ad                                                      ; 2087: ad          .
    .byte <l20b1                                                      ; 2088: b1          .
    .byte <l20b5                                                      ; 2089: b5          .
; The high bytes of the table of pointers
messages_hi:
    .byte >l20ad                                                      ; 208a: 20
    .byte >l20b1                                                      ; 208b: 20
    .byte >l20b5                                                      ; 208c: 20
; A table of 4 pointers (loaded at $2016; as many as point into the program)
sprites:
l208e = sprites+1
    .word l20bb                                                       ; 208d: bb 20       .
    .word l20c3                                                       ; 208f: c3 20       .
    .word l20cb                                                       ; 2091: cb 20       .
    .word l20d3                                                       ; 2093: d3 20       .
other_table:
    .byte 1, 2, 3, 4, 5, 6, 7, 8                                      ; 2095: 01 02 03... ...
levels:
    .byte 0                                                           ; 209d: 00          .
l209e:
    .byte 0                                                           ; 209e: 00          .
; A table of 3 pointers (loaded at $2027, after an entry that isn't one; as many as point into the program)
    .word l20db                                                       ; 209f: db 20       .
    .word l20dd                                                       ; 20a1: dd 20       .
    .word l20df                                                       ; 20a3: df 20       .
rows:
    .byte 0                                                           ; 20a5: 00          .
l20a6:
    .byte "X@Y"                                                       ; 20a6: 58 40 59    X@Y
    .byte $80, $5a, $c0, $5b                                          ; 20a9: 80 5a c0... .Z.
l20ad:
    .byte "One"                                                       ; 20ad: 4f 6e 65    One
    .byte 0                                                           ; 20b0: 00          .
l20b1:
    .byte "Two"                                                       ; 20b1: 54 77 6f    Two
    .byte 0                                                           ; 20b4: 00          .
l20b5:
    .byte "Three"                                                     ; 20b5: 54 68 72... Thr
    .byte 0                                                           ; 20ba: 00          .
l20bb:
    .byte 1, 2, 3, 4, 5, 6, 7, 8                                      ; 20bb: 01 02 03... ...
l20c3:
    .byte 2, 3, 4, 5, 6, 7, 8, 9                                      ; 20c3: 02 03 04... ...
l20cb:
    .byte 3, 4, 5, 6, 7, 8, 9, $0a                                    ; 20cb: 03 04 05... ...
l20d3:
    .byte 4, 5, 6, 7, 8, 9, $0a, $0b                                  ; 20d3: 04 05 06... ...
l20db:
    .byte $0a, $14                                                    ; 20db: 0a 14       ..
l20dd:
    .byte $1e, $28                                                    ; 20dd: 1e 28       .(
l20df:
    .byte $32, $3c                                                    ; 20df: 32 3c       2<

read_other:
    lda other_table,x                                                 ; 20e1: bd 95 20    ..
    rts                                                               ; 20e4: 60          `

pydis_end:

.assert (<l20ad) = $ad, error, "Assertion failed: <l20ad = $ad"
.assert (<l20b1) = $b1, error, "Assertion failed: <l20b1 = $b1"
.assert (<l20b5) = $b5, error, "Assertion failed: <l20b5 = $b5"
.assert (>l20ad) = $20, error, "Assertion failed: >l20ad = $20"
.assert (>l20b1) = $20, error, "Assertion failed: >l20b1 = $20"
.assert (>l20b5) = $20, error, "Assertion failed: >l20b5 = $20"
.assert (l20bb) = $20bb, error, "Assertion failed: l20bb = $20bb"
.assert (l20c3) = $20c3, error, "Assertion failed: l20c3 = $20c3"
.assert (l20cb) = $20cb, error, "Assertion failed: l20cb = $20cb"
.assert (l20d3) = $20d3, error, "Assertion failed: l20d3 = $20d3"
.assert (l20db) = $20db, error, "Assertion failed: l20db = $20db"
.assert (l20dd) = $20dd, error, "Assertion failed: l20dd = $20dd"
.assert (l20df) = $20df, error, "Assertion failed: l20df = $20df"

; Automatically generated labels:
;     l0071
;     l0073
;     l2047
;     l2048
;     l208e
;     l209e
;     l20a6
;     l20ad
;     l20b1
;     l20b5
;     l20bb
;     l20c3
;     l20cb
;     l20d3
;     l20db
;     l20dd
;     l20df
;     l3000
;     lffff
;     loop_c2046
;     loop_c2072
;     loop_c207f
;     return_1
;     sub_c207d

; Stats:
;
;     Total size (Code + Data) = 229 bytes
;     Code                     = 139 bytes (61%)
;     Data                     = 90 bytes (39%)
;
;     Number of instructions   = 66
;     Number of data bytes     = 62 bytes
;     Number of data words     = 14 bytes
;     Number of string bytes   = 14 bytes
;     Number of strings        = 4

