; Assemble with sjasmplus, to a plain binary:
;     sjasmplus --nologo --raw=program.bin this_file.asm

; Memory locations
l6000   equ $6000
l7000   equ $7000
l9000   equ $9000

    org $8000

pydis_start:
start:
    ld hl,$4000                                                       ; 8000: 21 00 40    !.@ A:-- BC:---- DE:---- HL:4000 IX:---- IY:---- SP:---- ------
    call sub_c8019                                                    ; 8003: cd 19 80    ... A:-- BC:---- DE:---- HL:4000 IX:---- IY:---- SP:---- ------
    ld hl,$5800                                                       ; 8006: 21 00 58    !.X A:-- BC:---- DE:---- HL:5800 IX:---- IY:---- SP:---- ------
    call sub_c8019                                                    ; 8009: cd 19 80    ... A:-- BC:---- DE:---- HL:5800 IX:---- IY:---- SP:---- ------
    call sub_c801c                                                    ; 800c: cd 1c 80    ... A:-- BC:0000 DE:---- HL:---- IX:---- IY:---- SP:---- --hpnc
    call sub_c8031                                                    ; 800f: cd 31 80    .1. A:-- BC:0000 DE:1001/2001 HL:---- IX:---- IY:---- SP:---- --H-nc
    call sub_c8045                                                    ; 8012: cd 45 80    .E. A:-- BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    call sub_c8074                                                    ; 8015: cd 74 80    .t. A:-- BC:---- DE:000- HL:---- IX:---- IY:---- SP:---- ----n-
    ret                                                               ; 8018: c9          .   A:-- BC:---- DE:000- HL:---- IX:---- IY:---- SP:---- ----n-

sub_c8019:
    ; On Entry:
    ;     HL: $4000 or $5800
    ld (hl),0                                                         ; 8019: 36 00       6.  A:-- BC:---- DE:---- HL:4000/5800 IX:---- IY:---- SP:---- ------
    ret                                                               ; 801b: c9          .   A:-- BC:---- DE:---- HL:4000/5800 IX:---- IY:---- SP:---- ------

sub_c801c:
    ld a,(l9000)                                                      ; 801c: 3a 00 90    :.. A:-- BC:---- DE:---- HL:5800 IX:---- IY:---- SP:---- ------
    and a                                                             ; 801f: a7          .   A:-- BC:---- DE:---- HL:5800 IX:---- IY:---- SP:---- --H-nc
    ld bc,$10                                                         ; 8020: 01 10 00    ... A:-- BC:0010 DE:---- HL:5800 IX:---- IY:---- SP:---- --H-nc
    jr z,c8028                                                        ; 8023: 28 03       (.  A:-- BC:0010 DE:---- HL:5800 IX:---- IY:---- SP:---- -zH-nc
    ld bc,$20                                                         ; 8025: 01 20 00    . . A:-- BC:0020 DE:---- HL:5800 IX:---- IY:---- SP:---- -zH-nc
c8028:
    ld hl,l6000                                                       ; 8028: 21 00 60    !.` A:-- BC:0010/0020 DE:---- HL:6000 IX:---- IY:---- SP:---- --H-nc
    ld de,l7000                                                       ; 802b: 11 00 70    ..p A:-- BC:0010/0020 DE:7000 HL:6000 IX:---- IY:---- SP:---- --H-nc
    ; Copy 16 or 32 bytes of memory from l6000 to l7000
    ldir                                                              ; 802e: ed b0       ..  A:-- BC:0000 DE:---- HL:---- IX:---- IY:---- SP:---- --hpnc
    ret                                                               ; 8030: c9          .   A:-- BC:0000 DE:---- HL:---- IX:---- IY:---- SP:---- --hpnc

sub_c8031:
    ld a,(l9000)                                                      ; 8031: 3a 00 90    :.. A:-- BC:0000 DE:---- HL:---- IX:---- IY:---- SP:---- --hpnc
    and a                                                             ; 8034: a7          .   A:-- BC:0000 DE:---- HL:---- IX:---- IY:---- SP:---- --H-nc
    ld hl,$1000                                                       ; 8035: 21 00 10    !.. A:-- BC:0000 DE:---- HL:1000 IX:---- IY:---- SP:---- --H-nc
    jr z,c803d                                                        ; 8038: 28 03       (.  A:-- BC:0000 DE:---- HL:1000 IX:---- IY:---- SP:---- -zH-nc
    ld hl,$2000                                                       ; 803a: 21 00 20    !.  A:-- BC:0000 DE:---- HL:2000 IX:---- IY:---- SP:---- -zH-nc
c803d:
    inc hl                                                            ; 803d: 23          #   A:-- BC:0000 DE:---- HL:1001/2001 IX:---- IY:---- SP:---- --H-nc
    ex de,hl                                                          ; 803e: eb          .   A:-- BC:0000 DE:1001/2001 HL:---- IX:---- IY:---- SP:---- --H-nc
    call sub_c8043                                                    ; 803f: cd 43 80    .C. A:-- BC:0000 DE:1001/2001 HL:---- IX:---- IY:---- SP:---- --H-nc
    ret                                                               ; 8042: c9          .   A:-- BC:0000 DE:1001/2001 HL:---- IX:---- IY:---- SP:---- --H-nc

sub_c8043:
    ; On Entry:
    ;     DE: $1001 or $2001
    ld a,(de)                                                         ; 8043: 1a          .   A:-- BC:0000 DE:1001/2001 HL:---- IX:---- IY:---- SP:---- --H-nc
    ret                                                               ; 8044: c9          .   A:-- BC:0000 DE:1001/2001 HL:---- IX:---- IY:---- SP:---- --H-nc

sub_c8045:
    ld a,(l9000)                                                      ; 8045: 3a 00 90    :.. A:-- BC:0000 DE:1001/2001 HL:---- IX:---- IY:---- SP:---- --H-nc
    and a                                                             ; 8048: a7          .   A:-- BC:0000 DE:1001/2001 HL:---- IX:---- IY:---- SP:---- --H-nc
    ld hl,l8060                                                       ; 8049: 21 60 80    !`. A:-- BC:0000 DE:1001/2001 HL:8060 IX:---- IY:---- SP:---- --H-nc
    jr z,c8051                                                        ; 804c: 28 03       (.  A:-- BC:0000 DE:1001/2001 HL:8060 IX:---- IY:---- SP:---- -zH-nc
    ld hl,l8064                                                       ; 804e: 21 64 80    !d. A:-- BC:0000 DE:1001/2001 HL:8064 IX:---- IY:---- SP:---- -zH-nc
c8051:
    call sub_c808f                                                    ; 8051: cd 8f 80    ... A:0- BC:0000 DE:1001/2001 HL:8060/8064 IX:---- IY:---- SP:---- --H-nc
    jr c8056                                                          ; 8054: 18 00       ..  A:0- BC:0000 DE:1001/2001 HL:8060/8064 IX:---- IY:---- SP:---- --H-nc

c8056:
    add a,a                                                           ; 8056: 87          .   A:-- BC:0000 DE:1001/2001 HL:8060/8064 IX:---- IY:---- SP:---- ----n-
    ld e,a                                                            ; 8057: 5f          _   A:-- BC:0000 DE:-0-- HL:8060/8064 IX:---- IY:---- SP:---- ----n-
    ld d,0                                                            ; 8058: 16 00       ..  A:-- BC:0000 DE:00-- HL:8060/8064 IX:---- IY:---- SP:---- ----n-
    add hl,de                                                         ; 805a: 19          .   A:-- BC:0000 DE:00-- HL:---- IX:---- IY:---- SP:---- ----n-
    ld a,(hl)                                                         ; 805b: 7e          ~   A:-- BC:0000 DE:00-- HL:---- IX:---- IY:---- SP:---- ----n-
    inc hl                                                            ; 805c: 23          #   A:-- BC:0000 DE:00-- HL:---- IX:---- IY:---- SP:---- ----n-
    ld h,(hl)                                                         ; 805d: 66          f   A:-- BC:0000 DE:00-- HL:---- IX:---- IY:---- SP:---- ----n-
    ld l,a                                                            ; 805e: 6f          o   A:-- BC:0000 DE:00-- HL:---- IX:---- IY:---- SP:---- ----n-
    jp (hl)                                                           ; 805f: e9          .   A:-- BC:0000 DE:00-- HL:---- IX:---- IY:---- SP:---- ----n-

; A jump table of 2 entries (for the JP (HL) at $805f)
l8060:
    dw sub_c8068                                                      ; 8060: 68 80       h.
    dw sub_c806b                                                      ; 8062: 6b 80       k.
; A jump table of 2 entries (for the JP (HL) at $805f)
l8064:
    dw sub_c806e                                                      ; 8064: 6e 80       n.
    dw sub_c8071                                                      ; 8066: 71 80       q.

sub_c8068:
    ld a,1                                                            ; 8068: 3e 01       >.  A:01 BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ret                                                               ; 806a: c9          .   A:01 BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------

sub_c806b:
    ld a,2                                                            ; 806b: 3e 02       >.  A:02 BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ret                                                               ; 806d: c9          .   A:02 BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------

sub_c806e:
    ld a,3                                                            ; 806e: 3e 03       >.  A:03 BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ret                                                               ; 8070: c9          .   A:03 BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------

sub_c8071:
    ld a,4                                                            ; 8071: 3e 04       >.  A:04 BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    ret                                                               ; 8073: c9          .   A:04 BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------

sub_c8074:
    ld a,(l9000)                                                      ; 8074: 3a 00 90    :.. A:-- BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- ------
    and a                                                             ; 8077: a7          .   A:-- BC:---- DE:---- HL:---- IX:---- IY:---- SP:---- --H-nc
    ld hl,l808b                                                       ; 8078: 21 8b 80    !.. A:-- BC:---- DE:---- HL:808b IX:---- IY:---- SP:---- --H-nc
    jr z,c8080                                                        ; 807b: 28 03       (.  A:-- BC:---- DE:---- HL:808b IX:---- IY:---- SP:---- -zH-nc
    ld hl,l808d                                                       ; 807d: 21 8d 80    !.. A:-- BC:---- DE:---- HL:808d IX:---- IY:---- SP:---- -zH-nc
c8080:
    call sub_c808f                                                    ; 8080: cd 8f 80    ... A:0- BC:---- DE:---- HL:808b/808d IX:---- IY:---- SP:---- --H-nc
    jr c8085                                                          ; 8083: 18 00       ..  A:0- BC:---- DE:---- HL:808b/808d IX:---- IY:---- SP:---- --H-nc

c8085:
    ld e,a                                                            ; 8085: 5f          _   A:0- BC:---- DE:--0- HL:808b/808d IX:---- IY:---- SP:---- --H-nc
    ld d,0                                                            ; 8086: 16 00       ..  A:0- BC:---- DE:000- HL:808b/808d IX:---- IY:---- SP:---- --H-nc
    add hl,de                                                         ; 8088: 19          .   A:0- BC:---- DE:000- HL:---- IX:---- IY:---- SP:---- ----n-
    ld a,(hl)                                                         ; 8089: 7e          ~   A:-- BC:---- DE:000- HL:---- IX:---- IY:---- SP:---- ----n-
    ret                                                               ; 808a: c9          .   A:-- BC:---- DE:000- HL:---- IX:---- IY:---- SP:---- ----n-

; A table of 2 bytes, indexed by DE (0 or 1), read at $8089
l808b:
    db $0a, $14                                                       ; 808b: 0a 14       ..
; A table of 2 bytes, indexed by DE (0 or 1), read at $8089
l808d:
    db $1e, $28                                                       ; 808d: 1e 28       .(

sub_c808f:
    ; On Exit:
    ;     A: 0 or 1
    ;     HL is preserved
    ld a,(l9000)                                                      ; 808f: 3a 00 90    :.. A:-- BC:---- DE:---- HL:8060/8064/808b/808d IX:---- IY:---- SP:---- --H-nc
    and a                                                             ; 8092: a7          .   A:-- BC:---- DE:---- HL:8060/8064/808b/808d IX:---- IY:---- SP:---- --H-nc
    ld a,0                                                            ; 8093: 3e 00       >.  A:00 BC:---- DE:---- HL:8060/8064/808b/808d IX:---- IY:---- SP:---- --H-nc
    ret z                                                             ; 8095: c8          .   A:00 BC:---- DE:---- HL:8060/8064/808b/808d IX:---- IY:---- SP:---- -zH-nc
    ld a,1                                                            ; 8096: 3e 01       >.  A:01 BC:---- DE:---- HL:8060/8064/808b/808d IX:---- IY:---- SP:---- -zH-nc
    ret                                                               ; 8098: c9          .   A:01 BC:---- DE:---- HL:8060/8064/808b/808d IX:---- IY:---- SP:---- -zH-nc

pydis_end:

    assert (l6000) == $6000
    assert (l7000) == $7000
    assert (l8060) == $8060
    assert (l8064) == $8064
    assert (l808b) == $808b
    assert (l808d) == $808d
    assert (sub_c8068) == $8068
    assert (sub_c806b) == $806b
    assert (sub_c806e) == $806e
    assert (sub_c8071) == $8071

; Automatically generated labels:
;     c8028
;     c803d
;     c8051
;     c8056
;     c8080
;     c8085
;     l6000
;     l7000
;     l8060
;     l8064
;     l808b
;     l808d
;     l9000
;     sub_c8019
;     sub_c801c
;     sub_c8031
;     sub_c8043
;     sub_c8045
;     sub_c8068
;     sub_c806b
;     sub_c806e
;     sub_c8071
;     sub_c8074
;     sub_c808f

; Stats:
;
;     Total size (Code + Data) = 153 bytes
;     Code                     = 141 bytes (92%)
;     Data                     = 12 bytes (8%)
;
;     Number of instructions   = 73
;     Number of data bytes     = 4 bytes
;     Number of data words     = 8 bytes
;     Number of string bytes   = 0 bytes
;     Number of strings        = 0

