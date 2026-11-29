; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Memory locations
l4000   equ $4000

    org $8000

pydis_start:
start:
    ld b,7                                                            ; 8000: 06 07       ..  A:-- BC:07-- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    call sub_c8055                                                    ; 8002: cd 55 80    .U. A:-- BC:07-- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ld a,b                                                            ; 8005: 78          x   A:07 BC:07-- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ld (result),a                                                     ; 8006: 32 74 80    2t. A:07 BC:07-- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    call c805b                                                        ; 8009: cd 5b 80    .[. A:00 BC:07-- DE:---- HL:---- IX:---- IY:---- SP:---- sZhPnc
    ld (result),a                                                     ; 800c: 32 74 80    2t. A:00 BC:07-- DE:---- HL:---- IX:---- IY:---- SP:---- sZhPnc
    jr nc,c8012                                                       ; 800f: 30 01       0.  A:00 BC:07-- DE:---- HL:---- IX:---- IY:---- SP:---- sZhPnC ; ALWAYS branch

    nop                                                               ; 8011: 00          .   A:-- BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------
; $8012 referenced 1 time by $800f
c8012:
    ld hl,$4000                                                       ; 8012: 21 00 40    !.@ A:-- BC:---- DE:---- HL:4000 IX:---- IY:---- SP:---- ------
    call sub_c805d                                                    ; 8015: cd 5d 80    .]. A:-- BC:00-- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ld hl,$4000                                                       ; 8018: 21 00 40    !.@ A:-- BC:00-- DE:---- HL:4000 IX:---- IY:---- SP:---- ------
    call sub_c805d                                                    ; 801b: cd 5d 80    .]. A:-- BC:00-- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ld b,5                                                            ; 801e: 06 05       ..  A:-- BC:05-- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    call sub_c8065                                                    ; 8020: cd 65 80    .e. A:05 BC:05-- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ld (result),a                                                     ; 8023: 32 74 80    2t. A:05 BC:05-- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ld de,$1234                                                       ; 8026: 11 34 12    .4. A:05 BC:05-- DE:1234 HL:---- IX:---- IY:---- SP:---- ------
    call sub_c8067                                                    ; 8029: cd 67 80    .g. A:05 BC:05-- DE:1234 HL:---- IX:---- IY:---- SP:---- ------
    ld (result),de                                                    ; 802c: ed 53 74... .St A:05 BC:05-- DE:1234 HL:---- IX:---- IY:---- SP:---- ------
    call sub_c806d                                                    ; 8030: cd 6d 80    .m. A:00 BC:01-- DE:1234 HL:---- IX:---- IY:---- SP:---- sZhPnc
    ld (result),a                                                     ; 8033: 32 74 80    2t. A:00 BC:01-- DE:1234 HL:---- IX:---- IY:---- SP:---- sZhPnc
    ld c,3                                                            ; 8036: 0e 03       ..  A:00 BC:0103 DE:1234 HL:---- IX:---- IY:---- SP:---- sZhPnc
    ld a,(result)                                                     ; 8038: 3a 74 80    :t. A:-- BC:0103 DE:1234 HL:---- IX:---- IY:---- SP:---- sZhPnc
    or a                                                              ; 803b: b7          .   A:-- BC:0103 DE:1234 HL:---- IX:---- IY:---- SP:---- --h-nc
    call z,c805b                                                      ; 803c: cc 5b 80    .[. A:-- BC:0103 DE:1234 HL:---- IX:---- IY:---- SP:---- --h-nc
    ld (result),bc                                                    ; 803f: ed 43 74... .Ct A:-- BC:0103 DE:1234 HL:---- IX:---- IY:---- SP:---- --h-nc
    ld c,9                                                            ; 8043: 0e 09       ..  A:-- BC:0109 DE:1234 HL:---- IX:---- IY:---- SP:---- --h-nc
    call sub_c8072                                                    ; 8045: cd 72 80    .r. A:-- BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ld (result),bc                                                    ; 8048: ed 43 74... .Ct A:-- BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ld b,4                                                            ; 804c: 06 04       ..  A:-- BC:04-- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ; Wait for 47 cycles
; $804e referenced 1 time by $804e
loop_c804e:
    djnz loop_c804e                                                   ; 804e: 10 fe       ..  A:-- BC:00-- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ld (result),bc                                                    ; 8050: ed 43 74... .Ct A:-- BC:00-- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ret                                                               ; 8054: c9          .   A:-- BC:00-- DE:---- HL:---- IX:---- IY:---- SP:---- ------

; $8055 referenced 1 time by $8002
sub_c8055:
    ; On Exit:
    ;     B is preserved
    ; 
    ; Used after the calls (call -> use):
    ;     B: $8002 -> $8006 ld
    push bc                                                           ; 8055: c5          .   A:-- BC:07-- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ld b,0                                                            ; 8056: 06 00       ..  A:-- BC:00-- DE:---- HL:---- IX:---- IY:---- SP:---- ------ ; Redundant instruction?
    ld c,b                                                            ; 8058: 48          H   A:-- BC:0000 DE:---- HL:---- IX:---- IY:---- SP:---- ------ ; Redundant instruction?
    pop bc                                                            ; 8059: c1          .   A:-- BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ret                                                               ; 805a: c9          .   A:-- BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------

; $805b referenced 3 times by $8009, $803c, $806f
c805b:
    ; On Exit:
    ;     A: 0
    ;     carry: clear
    ;     BC is preserved
    ; 
    ; Used after the calls (call -> use):
    ;     A: $8009 -> $800c ld
    ;     BC: $803c -> $803f ld
    ;     carry: $8009 -> $800f jr
    xor a                                                             ; 805b: af          .   A:00 BC:0--- DE:---- HL:---- IX:---- IY:---- SP:---- sZhPnc
    ret                                                               ; 805c: c9          .   A:00 BC:0--- DE:---- HL:---- IX:---- IY:---- SP:---- sZhPnc

; $805d referenced 2 times by $8015, $801b
sub_c805d:
    ; On Entry:
    ;     HL: $4000
    ; 
    ; Used on entry:
    ;     HL: $805f ld
    ld b,$10                                                          ; 805d: 06 10       ..  A:-- BC:10-- DE:---- HL:4000 IX:---- IY:---- SP:---- ------
    ; Clear 16 bytes of memory from l4000 onwards
; $805f referenced 1 time by $8062
loop_c805f:
    ld (hl),0                                                         ; 805f: 36 00       6.  A:-- BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    inc hl                                                            ; 8061: 23          #   A:-- BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    djnz loop_c805f                                                   ; 8062: 10 fb       ..  A:-- BC:00-- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ret                                                               ; 8064: c9          .   A:-- BC:00-- DE:---- HL:---- IX:---- IY:---- SP:---- ------

; $8065 referenced 1 time by $8020
sub_c8065:
    ; On Entry:
    ;     B: 5
    ; On Exit:
    ;     A: 5
    ; 
    ; Used on entry:
    ;     B: $8066 ret -> $8023 ld
    ; Used after the calls (call -> use):
    ;     A: $8020 -> $8023 ld
    ld a,b                                                            ; 8065: 78          x   A:05 BC:05-- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ret                                                               ; 8066: c9          .   A:05 BC:05-- DE:---- HL:---- IX:---- IY:---- SP:---- ------

; $8067 referenced 1 time by $8029
sub_c8067:
    ; On Exit:
    ;     DE is preserved
    ; 
    ; Used after the calls (call -> use):
    ;     DE: $8029 -> $802c ld
    exx                                                               ; 8067: d9          .   A:05 BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ld de,0                                                           ; 8068: 11 00 00    ... A:05 BC:---- DE:0000 HL:---- IX:---- IY:---- SP:---- ------
    exx                                                               ; 806b: d9          .   A:05 BC:05-- DE:1234 HL:---- IX:---- IY:---- SP:---- ------
    ret                                                               ; 806c: c9          .   A:05 BC:05-- DE:1234 HL:---- IX:---- IY:---- SP:---- ------

; $806d referenced 1 time by $8030
sub_c806d:
    ; On Exit:
    ;     A: 0
    ;     B: 1
    ; 
    ; Used after the calls (call -> use):
    ;     A: $8030 -> $8033 ld
    ;     B: $8030 -> $803f ld
    ld b,1                                                            ; 806d: 06 01       ..  A:05 BC:01-- DE:1234 HL:---- IX:---- IY:---- SP:---- ------
    jp c805b                                                          ; 806f: c3 5b 80    .[. A:05 BC:01-- DE:1234 HL:---- IX:---- IY:---- SP:---- ------

; $8072 referenced 1 time by $8045
sub_c8072:
    pop hl                                                            ; 8072: e1          .   A:-- BC:0109 DE:1234 HL:---- IX:---- IY:---- SP:---- --h-nc
    ret                                                               ; 8073: c9          .   A:-- BC:0109 DE:1234 HL:---- IX:---- IY:---- SP:---- --h-nc

; $8074 referenced 9 times by $8006, $800c, $8023, $802c, $8033, $8038, $803f, $8048, $8050
result:
    db 0, 0                                                           ; 8074: 00 00       ..
pydis_end:


; Label references by decreasing frequency:
;     result:       9
;     c805b:        3
;     sub_c805d:    2
;     c8012:        1
;     loop_c804e:   1
;     loop_c805f:   1
;     sub_c8055:    1
;     sub_c8065:    1
;     sub_c8067:    1
;     sub_c806d:    1
;     sub_c8072:    1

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

