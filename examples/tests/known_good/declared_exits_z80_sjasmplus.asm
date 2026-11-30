; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Memory locations
l7000   equ $7000
l7002   equ $7002
l7004   equ $7004
l7006   equ $7006
l7008   equ $7008
l700a   equ $700a
outside equ $9000
outside2 equ $9010
l9100   equ $9100

    org $8000

pydis_start:
start:
    ld bc,$1234                                                       ; 8000: 01 34 12    .4. A:-- BC:1234 DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ld de,$5678                                                       ; 8003: 11 78 56    .xV A:-- BC:1234 DE:5678 HL:---- IX:---- IY:---- SP:---- ------
    ld hl,$9abc                                                       ; 8006: 21 bc 9a    !.. A:-- BC:1234 DE:5678 HL:9abc IX:---- IY:---- SP:---- ------
    call outside                                                      ; 8009: cd 00 90    ... A:00 BC:1234 DE:5678 HL:---- IX:---- IY:---- SP:---- -----c ; Do something
    ld (l7000),bc                                                     ; 800c: ed 43 00... .C. A:00 BC:1234 DE:5678 HL:---- IX:---- IY:---- SP:---- -----c
    ld (l7002),de                                                     ; 8010: ed 53 02... .S. A:00 BC:1234 DE:5678 HL:---- IX:---- IY:---- SP:---- -----c
    ld (l7004),hl                                                     ; 8014: 22 04 70    ".p A:00 BC:1234 DE:5678 HL:---- IX:---- IY:---- SP:---- -----c
    ld (l7006),a                                                      ; 8017: 32 06 70    2.p A:00 BC:1234 DE:5678 HL:---- IX:---- IY:---- SP:---- -----c
    jr c,c8027                                                        ; 801a: 38 0b       8.  A:00 BC:1234 DE:5678 HL:---- IX:---- IY:---- SP:---- -----c
    call outside2                                                     ; 801c: cd 10 90    ... A:-- BC:---- DE:---- HL:4000 IX:---- IY:---- SP:---- -Z---- ; Do something else
    ld (hl),a                                                         ; 801f: 77          w   A:-- BC:---- DE:---- HL:4000 IX:---- IY:---- SP:---- -Z----
    exx                                                               ; 8020: d9          .   A:-- BC:---- DE:---- HL:1234 IX:---- IY:---- SP:---- -Z----
    ld (l7008),hl                                                     ; 8021: 22 08 70    ".p A:-- BC:---- DE:---- HL:1234 IX:---- IY:---- SP:---- -Z----
    exx                                                               ; 8024: d9          .   A:-- BC:---- DE:---- HL:4000 IX:---- IY:---- SP:---- -Z----
    jr z,c8029                                                        ; 8025: 28 02       (.  A:-- BC:---- DE:---- HL:4000 IX:---- IY:---- SP:---- -z---- ; ALWAYS branch

c8027:
    ld a,1                                                            ; 8027: 3e 01       >.  A:01 BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------
c8029:
    call inside                                                       ; 8029: cd 30 80    .0. A:05 BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ld (l700a),a                                                      ; 802c: 32 0a 70    2.p A:05 BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ret                                                               ; 802f: c9          .   A:05 BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------

; ***************************************************************************************
inside:
    ; On Exit:
    ;     A: 5
    ld a,(l9100)                                                      ; 8030: 3a 00 91    :.. A:-- BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ret                                                               ; 8033: c9          .   A:-- BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------

pydis_end:


; Automatically generated labels:
;     c8027
;     c8029
;     l7000
;     l7002
;     l7004
;     l7006
;     l7008
;     l700a
;     l9100

; Stats:
;
;     Total size (Code + Data) = 52 bytes
;     Code                     = 52 bytes (100%)
;     Data                     = 0 bytes (0%)
;
;     Number of instructions   = 21
;     Number of data bytes     = 0 bytes
;     Number of data words     = 0 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

