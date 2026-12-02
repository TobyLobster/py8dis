; Assemble with ca65 and its linker (from cc65), to a plain binary:
;     cl65 -t none -C ca65.cfg -o program.bin this_file.asm
; where ca65.cfg (as in py8dis's examples/ca65.cfg) holds:
;     MEMORY { MAIN: start = $0000, size = $10000, file = %O; }
;     SEGMENTS { CODE: load = MAIN, type = rw; }
; ('-t none': cl65's default target is the C64, whose character map would change
; the strings.)

; Memory locations

; Zero page ($0000-$00ff)
timer   = $0070
l0071   = $0071

; Other
status  = $fe60

    .org $2000

pydis_start:
start:
    jsr c202e                                                         ; 2000: 20 2e 20     .
    jsr c2034                                                         ; 2003: 20 34 20     4
    jsr sub_c203a                                                     ; 2006: 20 3a 20     :
    jsr c2041                                                         ; 2009: 20 41 20     A
    jsr c2047                                                         ; 200c: 20 47 20     G
    jsr sub_c204d                                                     ; 200f: 20 4d 20     M
    jsr c2055                                                         ; 2012: 20 55 20     U
    jsr c205d                                                         ; 2015: 20 5d 20     ]
    jsr c2065                                                         ; 2018: 20 65 20     e
    jsr c206d                                                         ; 201b: 20 6d 20     m
    jsr c2075                                                         ; 201e: 20 75 20     u
    jsr sub_c207c                                                     ; 2021: 20 7c 20     |
    jsr sub_c2083                                                     ; 2024: 20 83 20     .
    jsr sub_c208b                                                     ; 2027: 20 8b 20     .
    jsr c2092                                                         ; 202a: 20 92 20     .
    rts                                                               ; 202d: 60          `

; $202e referenced 2 times by $2000, $2031
c202e:
    ; Wait until bit 6 of status is set
    bit status                                                        ; 202e: 2c 60 fe    ,`.
    bvc c202e                                                         ; 2031: 50 fb       P.
    rts                                                               ; 2033: 60          `

; $2034 referenced 2 times by $2003, $2037
c2034:
    ; Wait until bit 7 of status is set
    bit status                                                        ; 2034: 2c 60 fe    ,`.
    bpl c2034                                                         ; 2037: 10 fb       ..
    rts                                                               ; 2039: 60          `

; $203a referenced 1 time by $2006
sub_c203a:
    nop                                                               ; 203a: ea          .
    ; Wait until bit 7 of status is clear
; $203b referenced 1 time by $203e
loop_c203b:
    lda status                                                        ; 203b: ad 60 fe    .`.
    bmi loop_c203b                                                    ; 203e: 30 fb       0.
    rts                                                               ; 2040: 60          `

; $2041 referenced 2 times by $2009, $2044
c2041:
    ; Wait until status is 0
    lda status                                                        ; 2041: ad 60 fe    .`.
    bne c2041                                                         ; 2044: d0 fb       ..
    rts                                                               ; 2046: 60          `

; $2047 referenced 2 times by $200c, $204a
c2047:
    ; Wait until status isn't 0
    lda status                                                        ; 2047: ad 60 fe    .`.
    beq c2047                                                         ; 204a: f0 fb       ..
    rts                                                               ; 204c: 60          `

; $204d referenced 1 time by $200f
sub_c204d:
    lda #$10                                                          ; 204d: a9 10       ..
    ; Wait until bit 4 of status is set
; $204f referenced 1 time by $2052
loop_c204f:
    bit status                                                        ; 204f: 2c 60 fe    ,`.
    beq loop_c204f                                                    ; 2052: f0 fb       ..
    rts                                                               ; 2054: 60          `

; $2055 referenced 2 times by $2012, $205a
c2055:
    ; Wait until any of bits 5 and 6 of status is set
    lda status                                                        ; 2055: ad 60 fe    .`.
    and #$60 ; '`'                                                    ; 2058: 29 60       )`
    beq c2055                                                         ; 205a: f0 f9       ..
    rts                                                               ; 205c: 60          `

; $205d referenced 2 times by $2015, $2062
c205d:
    ; Wait until bits 5 and 6 of status are clear
    lda status                                                        ; 205d: ad 60 fe    .`.
    and #$60 ; '`'                                                    ; 2060: 29 60       )`
    bne c205d                                                         ; 2062: d0 f9       ..
    rts                                                               ; 2064: 60          `

; $2065 referenced 2 times by $2018, $206a
c2065:
    ; Wait until status is 3
    lda status                                                        ; 2065: ad 60 fe    .`.
    cmp #3                                                            ; 2068: c9 03       ..
    bne c2065                                                         ; 206a: d0 f9       ..
    rts                                                               ; 206c: 60          `

; $206d referenced 2 times by $201b, $2072
c206d:
    ; On Exit:
    ;     C: set
    ; Wait until status is $10 or more
    lda status                                                        ; 206d: ad 60 fe    .`.
    cmp #$10                                                          ; 2070: c9 10       ..
    bcc c206d                                                         ; 2072: 90 f9       ..
    rts                                                               ; 2074: 60          `

; $2075 referenced 2 times by $201e, $2079
c2075:
    ; On Entry:
    ;     C is an input
    ; Wait until bit 0 of status is set
    lda status                                                        ; 2075: ad 60 fe    .`.
    ror                                                               ; 2078: 6a          j
    bcc c2075                                                         ; 2079: 90 fa       ..
    rts                                                               ; 207b: 60          `

; $207c referenced 1 time by $2021
sub_c207c:
    ; On Entry:
    ;     timer is an input
    lda timer                                                         ; 207c: a5 70       .p
    ; Wait until timer changes
; $207e referenced 1 time by $2080
loop_c207e:
    cmp timer                                                         ; 207e: c5 70       .p
    beq loop_c207e                                                    ; 2080: f0 fc       ..
    rts                                                               ; 2082: 60          `

; $2083 referenced 1 time by $2024
sub_c2083:
    ; On Entry:
    ;     timer is an input
    ldx timer                                                         ; 2083: a6 70       .p
    inx                                                               ; 2085: e8          .
    ; Wait until timer is X
; $2086 referenced 1 time by $2088
loop_c2086:
    cpx timer                                                         ; 2086: e4 70       .p
    bne loop_c2086                                                    ; 2088: d0 fc       ..
    rts                                                               ; 208a: 60          `

; $208b referenced 1 time by $2027
sub_c208b:
    ; On Entry:
    ;     timer is an input
    ldx #5                                                            ; 208b: a2 05       ..
    ; Wait until timer is 5
; $208d referenced 1 time by $208f
loop_c208d:
    cpx timer                                                         ; 208d: e4 70       .p
    bne loop_c208d                                                    ; 208f: d0 fc       ..
    rts                                                               ; 2091: 60          `

; $2092 referenced 2 times by $202a, $2097
c2092:
    lda status                                                        ; 2092: ad 60 fe    .`.
    sta l0071                                                         ; 2095: 85 71       .q
    bne c2092                                                         ; 2097: d0 f9       ..
    rts                                                               ; 2099: 60          `

pydis_end:


; Label references by decreasing frequency:
;     status:      12
;     timer:        5
;     c202e:        2
;     c2034:        2
;     c2041:        2
;     c2047:        2
;     c2055:        2
;     c205d:        2
;     c2065:        2
;     c206d:        2
;     c2075:        2
;     c2092:        2
;     l0071:        1
;     loop_c203b:   1
;     loop_c204f:   1
;     loop_c207e:   1
;     loop_c2086:   1
;     loop_c208d:   1
;     sub_c203a:    1
;     sub_c204d:    1
;     sub_c207c:    1
;     sub_c2083:    1
;     sub_c208b:    1

; Automatically generated labels:
;     c202e
;     c2034
;     c2041
;     c2047
;     c2055
;     c205d
;     c2065
;     c206d
;     c2075
;     c2092
;     l0071
;     loop_c203b
;     loop_c204f
;     loop_c207e
;     loop_c2086
;     loop_c208d
;     sub_c203a
;     sub_c204d
;     sub_c207c
;     sub_c2083
;     sub_c208b

; Stats:
;
;     Total size (Code + Data) = 154 bytes
;     Code                     = 154 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 73
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

