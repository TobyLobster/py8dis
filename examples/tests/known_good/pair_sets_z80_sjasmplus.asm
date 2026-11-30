; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Memory locations
l6000   equ $6000
l7000   equ $7000
l9000   equ $9000

    org $8000

pydis_start:
start:
    ld hl,$4000                                                       ; 8000: 21 00 40    !.@
    call sub_c8013                                                    ; 8003: cd 13 80    ...
    ld hl,$5800                                                       ; 8006: 21 00 58    !.X
    call sub_c8013                                                    ; 8009: cd 13 80    ...
    call sub_c8016                                                    ; 800c: cd 16 80    ...
    call sub_c802b                                                    ; 800f: cd 2b 80    .+.
    ret                                                               ; 8012: c9          .

sub_c8013:
    ; On Entry:
    ;     HL: $4000 or $5800
    ld (hl),0                                                         ; 8013: 36 00       6.
    ret                                                               ; 8015: c9          .

sub_c8016:
    ld a,(l9000)                                                      ; 8016: 3a 00 90    :..
    and a                                                             ; 8019: a7          .
    ld bc,$10                                                         ; 801a: 01 10 00    ...
    jr z,c8022                                                        ; 801d: 28 03       (.
    ld bc,$20                                                         ; 801f: 01 20 00    . .
c8022:
    ld hl,l6000                                                       ; 8022: 21 00 60    !.`
    ld de,l7000                                                       ; 8025: 11 00 70    ..p
    ; Copy 16 or 32 bytes of memory from l6000 to l7000
    ldir                                                              ; 8028: ed b0       ..
    ret                                                               ; 802a: c9          .

sub_c802b:
    ; On Entry:
    ;     DE is an input
    ld a,(l9000)                                                      ; 802b: 3a 00 90    :..
    and a                                                             ; 802e: a7          .
    ld hl,$1000                                                       ; 802f: 21 00 10    !..
    jr z,c8037                                                        ; 8032: 28 03       (.
    ld hl,$2000                                                       ; 8034: 21 00 20    !.
c8037:
    inc hl                                                            ; 8037: 23          #
    ex de,hl                                                          ; 8038: eb          .
    call sub_c803d                                                    ; 8039: cd 3d 80    .=.
    ret                                                               ; 803c: c9          .

sub_c803d:
    ; On Entry:
    ;     DE: $1001 or $2001
    ld a,(de)                                                         ; 803d: 1a          .
    ret                                                               ; 803e: c9          .

pydis_end:

    assert (l6000) == $6000
    assert (l7000) == $7000

; Automatically generated labels:
;     c8022
;     c8037
;     l6000
;     l7000
;     l9000
;     sub_c8013
;     sub_c8016
;     sub_c802b
;     sub_c803d

; Stats:
;
;     Total size (Code + Data) = 63 bytes
;     Code                     = 63 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 29
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

