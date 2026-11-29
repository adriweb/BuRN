/*
 * BuRN native runtime
 * -------------------
 *
 * The backup parser enters this image at $8D4E.  The linker fixes the image at
 * $8D4E..$90FE so the next allocation can start with its length word at $90FF
 * and its body at $9101.  Several addresses in the first 0x49 bytes are the
 * published CrASH ABI; padding and code placement there are therefore part of
 * the interface, not cosmetic layout.
 *
 * BuRN never copies a target into anonymous SafeRAM.  It either exchanges a
 * zero-policy program with the bytes at $9101 while retaining the OS edit
 * context, or uses _DelMem/_InsertMem to move a free-policy allocation to the
 * same execution boundary.  See ARCHITECTURE.md for the complete state and
 * stack contracts.
 */

/* The BURN program allocation begins at $8D24.  Its length word describes the
   parser prefix plus this native image; the first native byte is at $8D4E. */
.equ ANCHOR_LEN_WORD,  0x8D24
.equ ANCHOR_OLD_LEN,   0x03DD
.equ ANCHOR_FINAL_LEN, 0x03D9

/* Fixed execution boundary immediately following BURN. */
.equ TARGET_BASE,      0x90FF
.equ TARGET_CONTENT,   0x9101
.equ RAW_ENTRY,        0x9104

/* Conserved TI-82 RAM variables.  FPS is the top of user allocations and OPS
   is the bottom of the floating-point stack; free RAM is OPS-FPS+1. */
.equ tempMem,          0x8D0A
.equ FPBase,           0x8D0C
.equ FPS,              0x8D0E
.equ OPS,              0x8D12
.equ pTemp,            0x8D18
.equ symTable,         0xFE6E
.equ curRow,           0x800C
.equ curCol,           0x800D
.equ grafCurs,         0x8215

/* IY-relative OS flags.  Names and casing follow the repository's RAM equates. */
.equ editFlags,        1
.equ editOpen,         2
.equ apdFlags,         8
.equ apdAble,          2
.equ appFlags,         13
.equ appTextSave,      1
.equ sGrFlags,         20
.equ textFlags,        5
.equ textInverse,      3
.equ textWrite,        7

/* Three assembled bodies cover the six supported ROMs.  The default is useful
   for direct assembly, while the Makefile always selects a profile explicitly. */
.ifndef BURN_ROM_PROFILE
.equ BURN_ROM_PROFILE, 1900
.endif

/* ROM entry points are profile data.  RAM layout and the public shell ABI are
   conserved, but TI moved OS routines in 19.0 and again in 19.006.
   ROM_MEMCHK is retained as named profile data for compatibility diagnostics;
   BuRN shapes FPS/OPS but does not spend runtime bytes calling it itself. */
.if BURN_ROM_PROFILE == 1900
.equ ROM_GET_CSC,      0x01D4
.equ ROM_FORCE_CMD,    0x033C
.equ ROM_MEMCHK,       0x20C5
.equ ROM_INSERT_MEM,   0x2272
.equ ROM_DEL_MEM,      0x25A7
.equ ROM_CLOSE_EDIT,   0x2EEE
.equ ROM_CLR_WINDOW,   0x37CA
.equ ROM_CLR_LCD_FULL, 0x38B4
.equ ROM_RUN_INDIC_OFF, 0x3932
.equ ROM_RUN_INDIC_ON, 0x394A
.equ ROM_GRBUFCPY,     0x38C6
.equ ROM_PUT_S,        0x3914
.equ ROM_KEY_HAND,     0x393E
.equ ROM_PUT_C,        0x39EC
.elseif BURN_ROM_PROFILE == 19006
.equ ROM_GET_CSC,      0x01F3
.equ ROM_FORCE_CMD,    0x038F
.equ ROM_MEMCHK,       0x21F0
.equ ROM_INSERT_MEM,   0x239D
.equ ROM_DEL_MEM,      0x26D2
.equ ROM_CLOSE_EDIT,   0x3031
.equ ROM_CLR_WINDOW,   0x3A45
.equ ROM_CLR_LCD_FULL, 0x39CD
.equ ROM_RUN_INDIC_OFF, 0x3A6F
.equ ROM_RUN_INDIC_ON, 0x3A93
.equ ROM_GRBUFCPY,     0x39DF
.equ ROM_PUT_S,        0x3A2D
.equ ROM_KEY_HAND,     0x3A87
.equ ROM_PUT_C,        0x3B35
.else
/* ROMs 15.0, 16.0, 17.0 and 18.0 share this fixed-page ABI. */
.equ ROM_GET_CSC,      0x01D4
.equ ROM_FORCE_CMD,    0x033C
.equ ROM_MEMCHK,       0x20AB
.equ ROM_INSERT_MEM,   0x2258
.equ ROM_DEL_MEM,      0x258D
.equ ROM_CLOSE_EDIT,   0x2ED4
.equ ROM_CLR_WINDOW,   0x37B0
.equ ROM_CLR_LCD_FULL, 0x389A
.equ ROM_RUN_INDIC_OFF, 0x3918
.equ ROM_RUN_INDIC_ON, 0x3930
.equ ROM_GRBUFCPY,     0x38AC
.equ ROM_PUT_S,        0x38FA
.equ ROM_KEY_HAND,     0x3924
.equ ROM_PUT_C,        0x39D2
.endif

.equ KEY_DOWN,         0x01
.equ KEY_UP,           0x04
.equ KEY_ENTER,        0x09
.equ KEY_CLEAR,        0x0F

/* The LCD has eight text rows; the menu intentionally reserves two and shows
   the selected item plus five successors.  Seven bytes is the largest mover
   buffer that fits in the parser-visible fixed-ABI gap at $8D51. */
.equ PAGE_ROWS,        6
.equ MOVE_CHUNK,       7
.section .text, "ax"
.global burn_start
.global burn_end

/* The preserved BASIC parser exploit enters the native shell at $8D4E.  Keep
   the first instruction an unconditional jump: bytes immediately after it are
   scratch/state and are not executable startup code. */
burn_start:
    jp shell_main

/* The BASIC exploit reparses this byte; keep it zero between native runs. */
move_buffer:                   /* $8D51..$8D57: 7 bytes owned by BuRN */
.space MOVE_CHUNK,0
move_buffer_end:
.equ display_index, move_buffer+1 /* Menu-only alias; relocation is inactive. */

/* CrASH CP_HL_BC: compute HL-BC flags while returning the original HL. */
compare_hl_bc:
    push hl
    or a
    sbc hl,bc
    pop hl
    ret

random_7bit:
    /* Rotate-add state has a 244-call cycle with balanced high/low decisions.
       SRL returns 0..127 and exposes the discarded bit as pseudorandom carry. */
    ld a,0xA6
    add a,a
    adc a,0x3C
    ld (random_7bit+1),a
    srl a
    ret

/* CrASH CR_KHAND: BuRN's live allocation makes the OS key handler safe;
   retain the documented key-scan reset before entering it.  Tail-jumping also
   preserves the caller's return address and the OS routine's result. */
cr_khand_runtime:
    res 4,(iy+9)
    jp ROM_KEY_HAND

/* Fill only the unused bytes before the first published ABI object. */
.if (0x8D70 - 0x8D4E - (. - burn_start)) > 0
.space 0x8D70 - 0x8D4E - (. - burn_start), 0
.endif

/* CrASH 1.6 public state and fixed-entry ABI retained for compatible code.
   Programs address these locations directly, so none may move. */

apd_free:                      /* $8D70 */
    .word 0x0300
int_state:                     /* $8D72 */
    .byte 0
crash_ver:                     /* $8D73 */
    .byte 0x16

rom_call_entry:                /* $8D74 */
    jp rom_call_dispatch

/* CR_GRBCopy implementation.  Preserve the registers touched by the OS copy;
   its implementation leaves IX alone, matching CrASH's documented
   AF/BC/DE/HL/IX preservation contract.  The code occupies a published-entry
   gap that a normal control path cannot reach. */
graph_copy:                    /* $8D77..$8D86: unreachable fixed-ABI gap */
    push af
    push bc
    push de
    push hl
    call ROM_GRBUFCPY
    pop hl
    pop de
    pop bc
    pop af
    ret
.if BURN_ROM_PROFILE == 19006
/* The fixed-entry ABI leaves five otherwise unreachable bytes here.  Start
   the bounded classic/Ash CALL scan in that gap; its body follows the dispatcher. */
classic_patch_calls:
    ld a,b
    or a
    jp .ash_patch_check
.else
.space 0x8D88 - 0x8D4E - (. - burn_start), 0
.endif

exit_2_tios:                   /* $8D88 */
    jp target_forced_exit
/* The following four stubs keep their historical three-byte spacing. */
rand_entry:                    /* $8D8B */
    jp random_7bit
cp_hl_bc_entry:                /* $8D8E */
    jp compare_hl_bc
cr_khand_entry:                /* $8D91 */
    jp cr_khand_runtime
grb_copy_entry:                /* $8D94 */
    jp graph_copy

/*
 * Inline ROM_CALL dispatcher.
 *
 * A program emits "call $8D74" followed by a 16-bit SDK address.  The first
 * return address therefore points at that inline word.  We remove it, read and
 * translate the operand into DE, then push the address after the word followed
 * by the native ROM target.  The final RET enters the ROM; its RET returns to
 * the instruction following the inline operand.  Main AF/BC/DE/HL reach the
 * ROM routine unchanged because all dispatcher work uses the alternate set.
 */
rom_call_dispatch:
    ex af,af'
    exx
    pop hl
    ld e,(hl)
    inc hl
    ld d,(hl)
    inc hl
    push hl
.if BURN_ROM_PROFILE == 1900
    /* ROM 19.0 inserted 0x1A bytes at $050B.  Calls below the insertion retain
       their SDK address; calls at or above it receive that single delta. */
    ld hl,0xFAF5              /* -$050B: carry iff the SDK address is >= $050B */
    add hl,de
    jr nc,.rom_target_ready
    ld hl,0x001A
    add hl,de
    ex de,hl
.rom_target_ready:
.elseif BURN_ROM_PROFILE == 19006
    /*
     * ROM 19.006 moved the documented CrASH/SNG SDK entries in several blocks,
     * rather than by one global delta. Other pages and low calls stay direct;
     * only documented SDK entries in the translated pages are guaranteed.
     */
    ld hl,.rom_ranges_37
    ld a,d
    sub 0x21
    cp 2
    jr c,.rom_find_range       /* Pre-19 $21xx/$22xx use the +$0145 range. */
    jr z,.rom_add_012b         /* ROM 19.0 $23xx entries moved by $012B. */
    cp 4
    jr z,.rom_find_range       /* Pre-19 $25xx uses the +$0145 range. */
    sub 0x15
    jr nz,.rom_page_ready_19006
    ld a,e
    cp 0x06
    jr nz,.rom_target_ready_19006
    jr .rom_find_range         /* Only pre-19 $3606 uses the +$0145 range. */
.rom_page_ready_19006:
    dec a
    jr z,.rom_find_range
    ld l,.rom_ranges_38-burn_start+0x4E
    dec a
    jr z,.rom_find_range
    ld l,.rom_ranges_39-burn_start+0x4E
    dec a
    jr nz,.rom_target_ready_19006
.rom_find_range:
    /* Each page table is descending.  Select the first threshold <= E. */
    ld a,e
    cp (hl)
    inc hl
    jr nc,.rom_range_found
    inc hl
    jr .rom_find_range
.rom_range_found:
    /* Reconstruct the compact 16-bit delta.  Encoded low-byte bit 7 selects
       high byte 2 for +$0295; every other range uses high byte 1. */
    ld l,(hl)
    ld a,l
    rlca
    and 1
    inc a
    ld h,a
    jr .rom_add_delta
.rom_add_012b:
    ld hl,0x012B
.rom_add_delta:
    add hl,de
    ex de,hl
.rom_target_ready_19006:
.else
    /* CrASH's documented ROM_CALL operands are native on ROMs 15.0..18.0. */
    .space 11,0               /* Keep all non-public shell labels aligned with 19.0. */
.endif
    /* Stack after these pushes: [native target, inline continuation, caller]. */
    push de
    exx
    ex af,af'
    ret

.if BURN_ROM_PROFILE == 19006
/* Descending low-byte thresholds and encoded delta low bytes.  The terminal
   zero threshold makes every in-scope page lookup total. */
.rom_ranges_37:
    .byte 0xC8,0x39, 0xB0,0x95, 0x00,0x45
.rom_ranges_38:
    .byte 0xFA,0x33, 0xDC,0x2D, 0xD0,0x33, 0xCA,0x27, 0x7C,0x33, 0x00,0x39
.rom_ranges_39:
    .byte 0x24,0x63, 0x00,0x57

/* ROM 19.006 Ash direct-call compatibility.  Scan exactly the still-unconsumed
   body bytes supplied by the bounded name parser.  Like SNG's compatibility
   loader this is a linear byte scan, so data may look like an opcode, but
   operand reads never cross the allocation: fewer than three bytes means no
   complete CALL remains.  Only opcode $CD is patched; conditional CALLs are
   deliberately left untouched. */
.ash_patch_check:
    jr nz,.ash_scan_byte
    ld a,c
    cp 3
    ret c
.ash_scan_byte:
    ld a,(hl)
    inc hl
    dec bc
    cp 0xCD
    jr nz,.ash_continue
.ash_call_operand:
    /* Operands $01B8/$01C7/$01D4 move by +$1F.  $07F3 moves to $083A
       (+$47).  These are KEY_READ, STORE_KEY, GET_KEY and DISP_DELAY. */
    inc hl
    ld a,(hl)
    dec hl
    dec a
    jr z,.ash_page_01
    sub 6
    jr nz,.ash_continue
    ld a,(hl)
    cp 0xF3
    jr nz,.ash_continue
    ld (hl),0x3A
    inc hl
    inc (hl)
    dec hl
    jr .ash_continue
.ash_page_01:
    ld a,(hl)
    sub 0xB8
    jr z,.ash_add_1f
    sub 0x0F
    jr z,.ash_add_1f
    sub 0x0D
    jr nz,.ash_continue
.ash_add_1f:
    ld a,(hl)
    add a,0x1F
    ld (hl),a
.ash_continue:
    jp classic_patch_calls
.endif

shell_main:
    /* Native entry may follow a held-Enter parser launch.  Turn off the run
       indicator immediately and exclude interrupts while normalizing BURN's
       own allocation for the first time. */
    call ROM_RUN_INDIC_OFF
    di

    /* Stock CrASH has four unused tail bytes.  Delete them exactly once so
       BURN ends at $90FE and $90FF becomes a real allocation boundary.  Any
       third length indicates an incompatible/corrupt installation. */
    ld hl,(ANCHOR_LEN_WORD)
    ld de,ANCHOR_FINAL_LEN
    or a
    sbc hl,de
    jr z,.anchor_ready
    ld a,l
    sub ANCHOR_OLD_LEN-ANCHOR_FINAL_LEN
    or h
    jp nz,shell_fail
    ld hl,TARGET_BASE
    ld de,ANCHOR_OLD_LEN-ANCHOR_FINAL_LEN
    call ROM_DEL_MEM
    ld hl,ANCHOR_FINAL_LEN
    ld (ANCHOR_LEN_WORD),hl

.anchor_ready:
    /* Menu state is per invocation; compatible targets may return here, but a
       fresh BASIC launch always begins with the first catalog entry. */
    ei
    xor a
    ld (selected_index),a

menu_refresh:
    call draw_menu
.if BURN_ROM_PROFILE == 19006
    /* The size-specialized 19.006 build exits on an empty/out-of-range catalog. */
    jp nc,shell_exit
.else
    jr c,menu_key_loop
    /* A classic program can change the catalog before returning to BuRN. */
    ld hl,selected_index
    xor a
    or (hl)
    jp z,shell_exit
    ld (hl),0
    jr menu_refresh
.endif

menu_key_loop:
    /* Inhibit APD only while the menu owns execution.  EI/HALT lets the CPU
       sleep between interrupts instead of busy-polling the keyboard. */
    res apdAble,(iy+apdFlags)
.release:
    /* Debounce: wait through interrupt wakes until all keys are released. */
    ei
menu_release_idle_halt:
    halt
    call ROM_GET_CSC
    or a
    jr nz,.release
.press:
    /* Then wait for the next nonzero scan code. */
    ei
menu_idle_halt:
    halt
menu_idle_wake:
    call ROM_GET_CSC
    or a
    jr z,.press
    /* Targets and TI-OS must inherit the normal APD-enabled state. */
    set apdAble,(iy+apdFlags)
    cp KEY_CLEAR
    jp z,shell_exit
    cp KEY_ENTER
    jp z,launch_selected
    /* Key codes are sparse.  After ruling out Clear/Enter, subtract into the
       two supported navigation values and ignore everything else. */
    ld hl,selected_index
    dec a
    jr z,.down
    sub KEY_UP-KEY_DOWN
    jr z,.up
    jr menu_key_loop            /* Up/Down retain access to every catalog entry. */
.redraw:
    jr menu_refresh
.down:
    /* draw_menu leaves curRow equal to the number of visible entries.  One row
       means there is no compatible successor, so selection cannot advance. */
    ld a,(curRow)
    dec a
    jr z,menu_key_loop
    inc (hl)
    jr .redraw
.up:
    ld a,(hl)
    or a
    jr z,menu_key_loop
    dec (hl)
    jr .redraw

draw_menu:
    /* Drawing must not overwrite textShadow: the shell uses the LCD directly
       and owns the saved-home image only when it explicitly exits. */
    res appTextSave,(iy+appFlags)
    res textWrite,(iy+sGrFlags)
    res textInverse,(iy+textFlags) /* Always render black on white. */
    call ROM_CLR_LCD_FULL
    ld hl,0
    ld (curRow),hl
    ld a,'>'
    call ROM_PUT_C
    /* The first row is always the selected item.  Subsequent rows are found by
       ordinal rather than by retaining a VAT pointer across OS calls. */
    ld a,(selected_index)
    ld (display_index),a
    call find_nth_compatible
    ret nc
.draw_row:
.if BURN_ROM_PROFILE != 19006
    /* A full-width comment can advance the TI-OS cursor by itself. */
    ld b,a
    ld a,(curRow)
    push af
    ld a,b
.endif
    call .draw_entry
.if BURN_ROM_PROFILE != 19006
    pop af
    inc a
    ld (curRow),a
.else
    ld hl,curRow
    inc (hl)
    ld a,(hl)
.endif
    cp PAGE_ROWS
    jr nc,.draw_done
    ld a,1
    ld (curCol),a
    ld hl,display_index
    inc (hl)
    jr z,.draw_done             /* Do not wrap back to the first VAT entry. */
    ld a,(hl)
    call find_nth_compatible
    jr c,.draw_row
.draw_done:
    scf                         /* At least the selected entry was drawn. */
    ret

.draw_entry:
.if BURN_ROM_PROFILE != 19006
    /* Class 0 is raw and uses its VAT name.  Classes 1/2 are named headers. */
    or a
    jr nz,.classic_comment
.endif

    /* VAT program names are stored backwards below the length byte. */
    dec hl
    dec hl
    dec hl
    ld b,(hl)
    dec hl
.name_loop:
    ld a,(hl)
    call ROM_PUT_C
    dec hl
    djnz .name_loop
    ret

.if BURN_ROM_PROFILE != 19006
.classic_comment:
    ex de,hl                    /* Finder returns the allocation in DE. */
    ld de,5                     /* length word + 3-byte header */
    add hl,de                    /* Bounded user RAM keeps carry clear. */
    ld b,14
.comment_loop:
    ld a,(hl)
    inc hl
    or a
    jr z,.display_done
    call ROM_PUT_C
    djnz .comment_loop
    ld a,(hl)
    or a
    jr z,.display_done          /* Exactly 14 characters needs no ellipsis. */
    ld a,0xCE                   /* Lellipsis */
    call ROM_PUT_C
.display_done:
    ret
.endif

/*
 * Find compatible program ordinal A in descending-VAT order.
 *
 * Carry is set on success; HL returns its VAT type-byte address, DE its
 * allocation pointer, and A returns the launch class:
 *   0 = raw FE 82 0F (always free-policy),
 *   1 = CrASH/Ash header with policy byte zero,
 *   2 = CrASH/Ash header with policy byte nonzero.
 *
 * The ordinal is over compatible programs only.  Every lookup starts again at
 * symTable because relocation and OS edit calls can move VAT and data entries.
 */
find_nth_compatible:
    ld c,a
    ld hl,symTable
.scan_entry:
    ld de,(pTemp)
.if BURN_ROM_PROFILE == 19006
    /* 19.006 saves bytes by trusting the OS-generated VAT and needs only the
       exact bottom sentinel. */
    or a
    sbc hl,de
    jr z,.not_found
    add hl,de
.else
    /* Other profiles reject a header that crosses pTemp or cannot contain the
       five bytes required by a program VAT entry. */
    push hl
    or a
    sbc hl,de
    jr c,.header_gap_bad
    ld a,h
    or a
    jr nz,.header_gap_ok
    ld a,l
    cp 5
    jr nc,.header_gap_ok
.header_gap_bad:
    pop hl
    jr .not_found
.header_gap_ok:
    pop hl
.endif
    ld a,(hl)
    and 0x0F
    cp 0x05
    jr z,.program_type
    cp 0x06
    jr nz,.next_entry
.program_type:
    /* Program/protected-program VAT entries carry a big-endian data pointer in
       the two bytes immediately below the type byte. */
    push hl
    dec hl
    ld e,(hl)
    dec hl
    ld d,(hl)
.if BURN_ROM_PROFILE == 19006
    push de
.endif
    push bc
    call classify_candidate
    pop bc
.if BURN_ROM_PROFILE == 19006
    pop de
.endif
    pop hl
    jr nc,.next_entry
    ld b,a
    ld a,c
    or a
    jr z,.found
    dec c

.next_entry:
    call previous_vat_header
.if BURN_ROM_PROFILE != 19006
    jr nc,.not_found
.endif
    jr .scan_entry

.found:
.if BURN_ROM_PROFILE != 19006
    /* Classification may consume DE; reload the selected allocation pointer. */
    dec hl
    ld e,(hl)
    dec hl
    ld d,(hl)
    inc hl
    inc hl
.endif
    ld a,b
    scf
    ret
.not_found:
    or a
    ret

/* Return the previous variable's type-byte address from the current one in HL.
   Program-like variable types 5, 6 and 11 have a counted variable-length name;
   other VAT entries use the fixed six-byte backwards stride. */
previous_vat_header:
    ld a,(hl)
    and 0x0F
    sub 0x05
    cp 0x02
    jr c,.long_name
    sub 0x04
    jr z,.long_name
    ld de,-6
    add hl,de
.if BURN_ROM_PROFILE == 19006
    ret
.else
    jr .validate_previous
.endif
.long_name:
    or a                       /* The short-name range test may leave carry set. */
    dec hl
    dec hl
    dec hl
    ld e,(hl)
    ld d,0
    dec hl
    sbc hl,de
.if BURN_ROM_PROFILE == 19006
    ret
.else
.validate_previous:
    ld de,(pTemp)
    push hl
    or a
    sbc hl,de
    pop hl
    jr c,.bad_previous
    scf
    ret
.bad_previous:
    or a
    ret
.endif

/*
 * Classify the allocation whose length word is in DE.
 *
 * Validation is entirely bounded by the allocation and FPS: the length word,
 * marker, optional NUL-terminated name/comment, and at least one code byte must
 * all exist.  This prevents menu rendering and launch scanning from wandering
 * into the next variable or free RAM.  Carry means valid and A carries the
 * class documented above.
 */
classify_candidate:
    ex de,hl
.if BURN_ROM_PROFILE != 19006
    /* The source must be at/above $90FF so an overlapping exchange or backwards
       allocator move never crosses into BURN itself. */
    push hl
    ld de,TARGET_BASE
    or a
    sbc hl,de
    pop hl
    jr c,.invalid
.endif
    ld c,(hl)
    inc hl
    ld b,(hl)
    inc hl
    push hl
    /* Require allocation end = data+2+length to be no higher than FPS. */
    ld de,(FPS)
    ex de,hl
    or a
    sbc hl,de
    jr c,.invalid_pop
    sbc hl,bc
    pop hl
    jr c,.invalid
    ld a,b
    or a
    jr nz,.minimum_size_ok
    ld a,c
    cp 4
    jr c,.invalid
.minimum_size_ok:
    /* Raw header: FE 82 0F, immediately followed by executable code. */
    ld a,(hl)
    inc hl
    cp 0xFE
    jr nz,.try_crash
    ld a,(hl)
    inc hl
    cp 0x82
    jr nz,.invalid
    ld a,(hl)
    sub 0x0F
    jr nz,.invalid
                                /* raw FE 82 0F leaves A=0 */
    scf
    ret

.try_crash:
    /* CrASH: D5 policy 11; Ash 3.0: D9 policy 30. */
    ld d,0x11
    cp 0xD5
    jr z,.classic_marker
    ld d,0x30
    cp 0xD9
    jr nz,.invalid
.classic_marker:
    ld e,(hl)
    inc hl
    ld a,(hl)
    inc hl
    cp d
    jr nz,.invalid
    dec bc
    dec bc
    dec bc
.scan_comment:
    /* CPIR clears P/V only when BC reaches zero.  A NUL in the final byte is
       rejected because the layout would contain no executable body. */
    xor a
    cpir
    ret po                     /* Reject missing/final NUL with carry still clear. */
.if BURN_ROM_PROFILE == 19006
    call classic_patch_calls
.endif
    xor a
    cp e
    adc a,1                    /* policy 0 -> class 1; nonzero -> class 2 */
    scf
    ret
.invalid_pop:
    pop hl
.invalid:
    or a
    ret

launch_selected:
    /* Re-resolve the selection at launch time; no menu-time pointer is trusted. */
    ld a,(selected_index)
    call find_nth_compatible
    jp nc,shell_fail
    /* DEC maps class 1 (zero-policy) to A=0/Z=1.  Raw class 0 becomes $FF and
       class 2 becomes 1; both are free-policy.  AF is later stacked so this
       single value selects all return paths without a separate state byte. */
    dec a
.if BURN_ROM_PROFILE == 19006
    jr nz,.close_target_edit

    /* Keep the real edit context for a zero-policy target.  Its body is
       exchanged with the execution window, then exchanged back on return. */
    push hl                     /* Stable VAT header below length and policy. */
    /* An occupied CrASH context has no advertised free RAM: collapse FPS onto
       OPS+1 before dispatch. */
    ld hl,(OPS)
    inc hl
    ld (FPBase),hl
    ld (FPS),hl
    ld hl,(TARGET_BASE)
    ld a,h
    or l
    jp nz,shell_fail            /* Another relocated target owns the execution buffer. */
    ex de,hl                    /* HL=selected allocation. */
    ld c,(hl)
    inc hl
    ld b,(hl)
    inc hl
    push bc                     /* Retain the body length below the launch policy. */
    push af
    call swap_edit_target
    jr .target_positioned
.else
    jr nz,.close_target_edit

    /* Stock CrASH leaves no allocator gap while the edit context is open. */
    push hl                     /* Keep the stable VAT header below length and policy. */
    ld hl,(OPS)
    inc hl
    ld (FPBase),hl
    ld (FPS),hl
    ld hl,(TARGET_BASE)
    ld a,h
    or l
    jp nz,shell_fail            /* Another relocated target owns the execution buffer. */
.target_buffer_free:
    push af                     /* Zero encodes the occupied-context return path. */
    ex de,hl                    /* HL=selected allocation. */
    ld c,(hl)
    inc hl
    ld b,(hl)
    inc hl
    pop af
    push bc                     /* Retain the body length below the launch policy. */
    push af
    call swap_edit_target
    jr .target_positioned
.endif
.close_target_edit:
.if BURN_ROM_PROFILE != 19006
    /* Free-policy stack base, bottom to top: VAT header, policy, temporary VAT
       copy.  ROM_CLOSE_EDIT may move allocations, so only the stable header is
       retained and its data pointer is reloaded afterward. */
    push hl                     /* Retain the VAT header below the launch policy. */
    push af                     /* $FF raw, 1 for a byte-nonzero classic header. */
    push hl
.endif
    call ROM_CLOSE_EDIT
    /* Closing the edit context changes RAM geometry; reload the selected
       allocation pointer from its VAT header.  On 19.006, re-find the selected
       entry instead of assuming the pre-close header/pointer pair is current. */
.if BURN_ROM_PROFILE == 19006
    /* This profile trades code size for a fresh ordinal lookup. */
    ld a,(selected_index)
    call find_nth_compatible
    push hl                     /* Retain the stable VAT header below policy. */
    dec a                       /* Recreate the launch policy and its Z flag. */
    push af
.else
    pop hl
    dec hl
    ld e,(hl)
    dec hl
    ld d,(hl)
.endif
.if BURN_ROM_PROFILE == 19006
    dec hl                      /* Point at the selected VAT data pointer. */
    dec hl
    push hl                     /* Keep it below the mover's remaining length. */
.endif
.target_edit_ready:
    /* Relocation mutates allocation geometry and must be atomic with respect to
       the ROM interrupt handler. */
    di

    ex de,hl                    /* HL=allocation, DE=VAT pointer-high byte. */
    ld bc,TARGET_BASE
    or a
    sbc hl,bc
    /* find_nth_compatible already proved source_ptr >= TARGET_BASE. */
.if BURN_ROM_PROFILE == 19006
    jr z,.move_done             /* Pop and normalize the saved VAT pointer. */
.else
    jr z,.target_positioned
    push de                     /* Header moves only when the allocation moves. */
.endif
    add hl,bc

    /* Move from the allocation's fixed end towards its length word.  Deleting
       a tail chunk and inserting the same size at TARGET_BASE leaves the source
       end fixed while prepending chunks in original order.  Include the two-
       byte length word so the final allocation begins exactly at $90FF. */
    ld c,(hl)
    inc hl
    ld b,(hl)
    inc hl
    add hl,bc
    ld (source_ptr),hl
    inc bc
    inc bc
    push bc

.move_loop:
    /* Stack top is the number of bytes still to move.  The final iteration may
       use 1..6 bytes; otherwise every transaction is MOVE_CHUNK bytes. */
    pop hl
    ld bc,MOVE_CHUNK
    or a
    sbc hl,bc
    jr nc,.chunk_ready
.partial_chunk:
    add hl,bc
    ld c,l
    ld b,h
    /* H is already zero because the remainder is smaller than MOVE_CHUNK. */
    ld l,b
.chunk_ready:
    /* Copy the next source tail into the only BuRN-owned scratch buffer. */
    push hl
    push bc
    ld hl,(source_ptr)
    or a
    sbc hl,bc
    push hl
    ld de,move_buffer
    ldir

    pop hl
    pop de
    push de
    /* Deletion creates exactly the space consumed by the matching insertion,
       so the algorithm works even when _MemChk reports very little free RAM. */
    call ROM_DEL_MEM

    pop hl
    push hl
    ld de,TARGET_BASE
    call ROM_INSERT_MEM

    pop bc
    push bc
    ld hl,move_buffer
    ld de,TARGET_BASE
    ldir
    pop bc

    pop hl
    ld a,h
    or l
    jr z,.move_done
    push hl
    jr .move_loop

.move_done:
    /* The first scratch byte is parser-visible and must be zero before a later
       BASIC launch.  A is necessarily zero when the remaining count reaches 0. */
    ld (move_buffer),a
    /* Program VAT pointers are high byte then low byte immediately below type. */
    pop hl
    ld (hl),0x90
    inc hl
    ld (hl),0xFF

.target_positioned:
    /* Resolve the executable entry from the live image at $9101. */
.if BURN_ROM_PROFILE == 19006
    ld hl,RAW_ENTRY
    ld a,(TARGET_CONTENT)
    sub 0xFE
    jr z,.launch
.else
    ld hl,TARGET_CONTENT
    ld a,(TARGET_CONTENT)
    sub 0xFE
    jr nz,.crash_entry
    ld hl,RAW_ENTRY
    jr .launch
.endif

.crash_entry:
.if BURN_ROM_PROFILE != 19006
    ld hl,RAW_ENTRY
.endif
    ld bc,(TARGET_BASE)
    dec bc
    dec bc
    dec bc
    /* Search the already-validated CrASH/Ash name again to derive the code
       address.  BC starts at body length minus the three header bytes. */
    xor a
    cpir
.if BURN_ROM_PROFILE == 19006
    /* find_nth_compatible already proved that this bounded NUL exists. */
.else
    jp po,shell_fail           /* Require a NUL before the last body byte. */
.endif
    inc a                      /* Preserve the later classic-initializer NZ test. */

.launch:
    /* Construct a RET-based indirect call without clobbering target registers:
       push BuRN's return PC, then the target PC; target_call's RET consumes the
       latter and a target RET consumes the former. */
    res textWrite,(iy+sGrFlags)
    ld de,.target_return
    push de
    push hl
    /* Z is set only for raw programs.  CrASH/Ash also clear cursor state. */
    jr z,zero_general_registers

classic_init_start:
classic_init:
    /* Keep all common SafeRAM intact.  In particular, textShadow becomes the
       home screen after exit and plotSScreen may contain live graph state.
       Preserve the useful, non-SafeRAM part of the classic launch contract:
       zero cursors and the documented general registers. */
    xor a
    ld b,a
    ld c,a
    ld (curRow),bc
    ld (grafCurs),bc
    jr zero_remaining_registers

    /* Raw programs receive the same zeroed general-register handoff. */
zero_general_registers:
    xor a
    ld b,a
    ld c,a
zero_remaining_registers:
    ld d,a
    ld e,a
    ld h,a
    ld l,a
    push bc
    pop ix
classic_init_end:
target_ready:
    /* Interrupts were disabled during allocator operations.  Programs inherit
       the normal enabled state expected by CrASH and Ash software. */
    ei
target_call:
    ret

target_forced_exit:
    /* EXIT_2_TIOS permits CALL or JP.  Discard target-side return addresses
       until BuRN's $90xx return frame is reached; relocated code starts at
       TARGET_CONTENT ($9101), so every target return has a high byte >= $91. */
.pop_target_frame:
    pop hl
    ld a,h
    cp TARGET_CONTENT >> 8
    jr nc,.pop_target_frame
.if BURN_ROM_PROFILE != 19006
    /* Unlike 19.006, normal raw/zero-policy returns can re-enter the menu on
       these profiles.  A forced exit must use the separate home-only decoder. */
    jr .forced_return
.endif
.target_return:
    /* Launch stack immediately below BuRN's return address:
       zero-policy: [policy AF, length BC, VAT HL]
       free-policy: [policy AF, VAT header HL]
       The profile branch below consumes exactly its matching shape. */
    pop af
.if BURN_ROM_PROFILE == 19006
    /* The saved policy also preserves Z: set only for byte-zero headers. */
    jr z,.restore_after_exit
    pop hl                       /* Stable VAT header -> data-pointer field. */
/* 19.006 inlines the vacater here to fit its different return topology.  Rotate
   the executed allocation behind every intervening allocation without free
   scratch RAM, then force the TI-OS home context for every target. */
vacate_target:
    dec hl
    dec hl
    push hl
    ld bc,(TARGET_BASE)
    inc bc
    inc bc
    push bc
    push bc
.rotate_chunk:
    /* BC becomes min(remaining allocation bytes, MOVE_CHUNK). */
    pop hl
    ld bc,MOVE_CHUNK
    or a
    sbc hl,bc
    jr nc,.vacate_chunk_ready
    add hl,bc
    ld c,l
    ld b,h
    ld l,b
.vacate_chunk_ready:
    /* Remove bytes from $90FF and append them at FPS.  Repeating this rotates
       the target past all intervening allocations while preserving its body. */
    push hl
    push bc
    ld hl,TARGET_BASE
    ld de,move_buffer
    ldir
    pop de
    push de
    ld hl,TARGET_BASE
    call ROM_DEL_MEM
    ld de,(FPS)
    pop hl
    push hl
    call ROM_INSERT_MEM
    pop bc
    ld hl,move_buffer
    ldir
    pop hl
    push hl
    ld a,h
    or l
    jr nz,.rotate_chunk
    pop hl
    ld hl,(FPS)
    pop bc
    /* New target start = final FPS - original allocation size. */
    sbc hl,bc
    ex de,hl
    pop hl
    ld (hl),d
    inc hl
    ld (hl),e
    res editOpen,(iy+editFlags)
shell_fail:
shell_exit:
    /* _ClrWindow homes the cursor and, with text saving enabled, also blanks
       the saved home screen. */
    set appTextSave,(iy+appFlags)
    call ROM_CLR_WINDOW
    call ROM_RUN_INDIC_ON
shell_exit_handoff:
    jp ROM_FORCE_CMD
.restore_after_exit:
    /* 19.006 does not return directly to the menu.  Restore a zero-policy body
       to its OS allocation, close the edit context, and take the common clean
       home-screen handoff. */
    pop bc
    pop hl
    call restore_edit_target
    /* Release the restored edit context before handing control to TI-OS. */
    call ROM_CLOSE_EDIT
    jr shell_exit
.else
    /* <=19.0 policy encoding after INC/DEC:
         raw ($FF) -> menu return after normal RET,
         zero (0)  -> restore and menu return,
         free (1)  -> vacate and shell exit.
       A forced EXIT_2_TIOS enters below and always chooses a shell exit. */
    inc a
    jr z,.menu_return
    dec a
    jr nz,.clear_and_exit
    pop bc
    pop hl
    call restore_edit_target
.menu_return:
    call ROM_RUN_INDIC_OFF
    jp menu_refresh
.endif

/* Swap BC bytes between an OS-owned program body at HL and $9101.

   The ranges may overlap, so this is an exchange rather than two bulk copies:
   each source byte is saved in A, LDI copies the execution-window byte into the
   allocation, and the saved byte is written back to the window.  P/V from LDI
   is the loop counter. */
swap_edit_target:
    ld de,TARGET_CONTENT
.swap_byte:
    ld a,(de)
    ldi
    dec hl
    ld (hl),a
    inc hl
    ret po
    jr .swap_byte

/* Reload a possibly moved allocation through its stable VAT header, restore
   its content length, then reverse the overlapping exchange.  The VAT pointer
   is big-endian (high byte first), unlike ordinary Z80 little-endian words. */
restore_edit_target:
    dec hl
    ld e,(hl)
    dec hl
    ld d,(hl)
    ex de,hl
    ld (hl),c
    inc hl
    ld (hl),b
    inc hl

/* Reverse direction is required on return because the two ranges overlap; a
   forward exchange could overwrite bytes that have not yet been restored. */
swap_edit_target_back:
    ex de,hl
    ld hl,TARGET_CONTENT-1
    add hl,bc
    ex de,hl
    add hl,bc
.swap_byte_back:
    dec hl
    ld a,(de)
    ldd
    inc hl
    ld (hl),a
    ret po
    jr .swap_byte_back

.if BURN_ROM_PROFILE != 19006
.clear_and_exit:
    /* A free-RAM program may have consumed or reorganized that RAM.  BuRN
       streams the relocated allocation behind every intervening allocation,
       vacating the next run's execution boundary without scratch RAM. */
    pop hl
    jr vacate_target
.endif

.if BURN_ROM_PROFILE != 19006
.forced_return:
    /* Restore a zero-policy exchanged body; raw and free-policy targets have no
       exchange to undo and take the vacate/home path instead. */
    pop af
    or a
    jr nz,.clear_and_exit
.restore_and_exit:
    pop bc
    pop hl
    call restore_edit_target
    jr shell_exit
.endif

.if BURN_ROM_PROFILE != 19006
/* Rotate the executed allocation behind every intervening allocation without
   requiring free scratch RAM.  Each delete creates the byte immediately used
   by the matching insert, so even a program which consumed all free RAM can
   be put away safely. */
vacate_target:
    /* HL is the selected VAT type byte.  Preserve the address of its big-endian
       data pointer and the allocation's original size (length word + body). */
    dec hl
    dec hl
    push hl                     /* VAT data-pointer high byte. */
    ld bc,(TARGET_BASE)
    inc bc
    inc bc
    push bc
    push bc
.rotate_chunk:
    pop hl
    ld bc,MOVE_CHUNK
    or a
    sbc hl,bc
    jr nc,.vacate_chunk_ready
    add hl,bc
    ld c,l
    ld b,h
    ld l,b
.vacate_chunk_ready:
    /* Delete the current prefix and append it at FPS.  The paired operations
       have zero net memory demand and the seven-byte buffer preserves content. */
    push hl
    push bc
    ld hl,TARGET_BASE
    ld de,move_buffer
    ldir
    pop de
    push de
    ld hl,TARGET_BASE
    call ROM_DEL_MEM
    ld de,(FPS)
    pop hl
    push hl
    call ROM_INSERT_MEM
    pop bc
    ld hl,move_buffer
    ldir
    pop hl
    push hl
    ld a,h
    or l
    jr nz,.rotate_chunk
    pop hl
    ld hl,(FPS)
    /* The rotated target is now a permanent last allocation.  Normalize the
       temporary-memory boundary before the home context calls _cleanAll; a
       same-session zero-policy run otherwise leaves it four bytes too low and
       cleanup consumes unrelated bytes with this target.  ROM 19.006 already
       normalizes the context by returning every zero-policy program home. */
    ld (tempMem),hl
    pop bc
    /* Calculate the rotated allocation's new start and publish it in the VAT. */
    sbc hl,bc
    ex de,hl
    pop hl
    ld (hl),d
    inc hl
    ld (hl),e
    res editOpen,(iy+editFlags)
.endif

.if BURN_ROM_PROFILE != 19006
shell_fail:
shell_exit:
    /* Menu and restored zero-policy exits own a valid edit context.  Free-RAM
       exits clear editOpen first, making this a safe no-op for their unrelated
       edit pointers. */
    call ROM_CLOSE_EDIT
    /* _ClrWindow homes the cursor and, with text saving enabled, also blanks
       the saved home screen. */
    set appTextSave,(iy+appFlags)
    call ROM_CLR_WINDOW
    call ROM_RUN_INDIC_ON
shell_exit_handoff:
    /* Tail-jump: TI-OS owns the stack and screen context from here onward. */
    jp ROM_FORCE_CMD
.endif

.if BURN_ROM_PROFILE == 19006
/* 19.006 aliases selected_index with source_ptr[0].  Menu lookup and relocation
   never run concurrently, so the second byte plus this alias still provide a
   two-byte mover pointer without spending another byte. */
source_ptr:
selected_index:
    .byte 0
    /* source_ptr is a length-two mover slot when the menu is inactive. */
    .byte 0
.else
/* Other profiles have three private bytes: one catalog ordinal and one
   little-endian relocation source pointer. */
selected_index:
    .byte 0
source_ptr:
    .word 0
.endif
private_state_end:

/* Every build is padded to the fixed CrASH-sized allocation.  The linker and
   this assembly-time assertion independently reject overflow or underfill. */
.if (0x90FF - 0x8D4E - (. - burn_start)) > 0
.space 0x90FF - 0x8D4E - (. - burn_start), 0
.endif
burn_end:

.if (burn_end-burn_start) != (0x90FF-0x8D4E)
.error "BuRN body must end exactly at $90FF"
.endif
