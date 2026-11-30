; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Memory locations
l4000   equ $4000

    org $8000

pydis_start:
start:
    ld b,7                                                            ; 8000: 06 07       ..
    call sub_c8055                                                    ; 8002: cd 55 80    .U.
    ld a,b                                                            ; 8005: 78          x
    ld (result),a                                                     ; 8006: 32 74 80    2t.
    call c805b                                                        ; 8009: cd 5b 80    .[.
    ld (result),a                                                     ; 800c: 32 74 80    2t.
    jr nc,c8012                                                       ; 800f: 30 01       0.  ; ALWAYS branch

    nop                                                               ; 8011: 00          .
c8012:
    ld hl,$4000                                                       ; 8012: 21 00 40    !.@
    call sub_c805d                                                    ; 8015: cd 5d 80    .].
    ld hl,$4000                                                       ; 8018: 21 00 40    !.@
    call sub_c805d                                                    ; 801b: cd 5d 80    .].
    ld b,5                                                            ; 801e: 06 05       ..
    call sub_c8065                                                    ; 8020: cd 65 80    .e.
    ld (result),a                                                     ; 8023: 32 74 80    2t.
    ld de,$1234                                                       ; 8026: 11 34 12    .4.
    call sub_c8067                                                    ; 8029: cd 67 80    .g.
    ld (result),de                                                    ; 802c: ed 53 74... .St
    call sub_c806d                                                    ; 8030: cd 6d 80    .m.
    ld (result),a                                                     ; 8033: 32 74 80    2t.
    ld c,3                                                            ; 8036: 0e 03       ..
    ld a,(result)                                                     ; 8038: 3a 74 80    :t.
    or a                                                              ; 803b: b7          .
    call z,c805b                                                      ; 803c: cc 5b 80    .[.
    ld (result),bc                                                    ; 803f: ed 43 74... .Ct
    ld c,9                                                            ; 8043: 0e 09       ..
    call sub_c8072                                                    ; 8045: cd 72 80    .r.
    ld (result),bc                                                    ; 8048: ed 43 74... .Ct
    ld b,4                                                            ; 804c: 06 04       ..
    ; Wait for 47 cycles
loop_c804e:
    djnz loop_c804e                                                   ; 804e: 10 fe       ..
    ld (result),bc                                                    ; 8050: ed 43 74... .Ct
    ret                                                               ; 8054: c9          .

sub_c8055:
    ; On Exit:
    ;     A, BC, DE, HL, IX, IY, carry, zero, sign, parity/overflow, half carry and
    ;     subtract are preserved
    ;     Stack: 2 bytes
    push bc                                                           ; 8055: c5          .
    ld b,0                                                            ; 8056: 06 00       ..  ; Redundant instruction?
    ld c,b                                                            ; 8058: 48          H   ; Redundant instruction?
    pop bc                                                            ; 8059: c1          .
    ret                                                               ; 805a: c9          .

c805b:
    ; On Exit:
    ;     A: 0
    ;     carry: clear
    ;     zero: set
    ;     sign: clear
    ;     parity/overflow: set
    ;     half carry: clear
    ;     subtract: clear
    ;     BC, DE, HL, IX and IY are preserved
    ;     Stack: 0 bytes
    xor a                                                             ; 805b: af          .
    ret                                                               ; 805c: c9          .

sub_c805d:
    ; On Entry:
    ;     HL: $4000
    ; On Exit:
    ;     B: 0
    ;     A, C, DE, IX, IY, carry, zero, sign, parity/overflow, half carry and subtract
    ;     are preserved
    ;     Stack: 0 bytes
    ld b,$10                                                          ; 805d: 06 10       ..
    ; Clear 16 bytes of memory from l4000 onwards
loop_c805f:
    ld (hl),0                                                         ; 805f: 36 00       6.
    inc hl                                                            ; 8061: 23          #
    djnz loop_c805f                                                   ; 8062: 10 fb       ..
    ret                                                               ; 8064: c9          .

sub_c8065:
    ; On Entry:
    ;     B: 5
    ; On Exit:
    ;     A: 5
    ;     BC, DE, HL, IX, IY, carry, zero, sign, parity/overflow, half carry and
    ;     subtract are preserved
    ;     Stack: 0 bytes
    ld a,b                                                            ; 8065: 78          x
    ret                                                               ; 8066: c9          .

sub_c8067:
    ; On Exit:
    ;     DE': 0
    ;     A, BC, DE, HL, IX, IY, carry, zero, sign, parity/overflow, half carry,
    ;     subtract, A', BC', HL', carry', zero', sign', parity/overflow', half carry'
    ;     and subtract' are preserved
    ;     Stack: 0 bytes
    exx                                                               ; 8067: d9          .
    ld de,0                                                           ; 8068: 11 00 00    ...
    exx                                                               ; 806b: d9          .
    ret                                                               ; 806c: c9          .

sub_c806d:
    ; On Exit:
    ;     A: 0
    ;     B: 1
    ;     carry: clear
    ;     zero: set
    ;     sign: clear
    ;     parity/overflow: set
    ;     half carry: clear
    ;     subtract: clear
    ;     C, DE, HL, IX and IY are preserved
    ;     Stack: 0 bytes
    ld b,1                                                            ; 806d: 06 01       ..
    jp c805b                                                          ; 806f: c3 5b 80    .[.

sub_c8072:
    pop hl                                                            ; 8072: e1          .
    ret                                                               ; 8073: c9          .

result:
    db 0, 0                                                           ; 8074: 00 00       ..
pydis_end:


; Automatically generated labels:
;     c8012
;     c805b
;     l4000
;     loop_c804e
;     loop_c805f
;     sub_c8055
;     sub_c805d
;     sub_c8065
;     sub_c8067
;     sub_c806d
;     sub_c8072

; Stats:
;
;     Total size (Code + Data) = 118 bytes
;     Code                     = 116 bytes (98%)
;     Data                     = 2 bytes (2%)
;
;     Number of instructions   = 54
;     Number of data bytes     = 2 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

