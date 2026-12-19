# IDA script (File > Script file, or idalib): names/comments the integrity & anti-hook machinery of a
# Promon SHIELD dylib (or its promon-deob output) using research/rasp-integrity/integrity.json.
# Sample is picked from the input file name (laserx, scrollx, magicx, soilx, reefx, mobileappx, newstatex).
import json, os, re
import idc, ida_funcs, ida_name, idaapi, ida_nalt
HERE = os.path.dirname(os.path.abspath(__file__)) if '__file__' in globals() else os.getcwd()
J = os.path.join(HERE, '..', 'integrity.json')
if not os.path.exists(J):   # published layout: the catalogue lives in data/catalog/
    J = os.path.join(HERE, '..', '..', 'data', 'catalog', 'integrity.json')
data = json.load(open(J))
inp = os.path.basename(ida_nalt.get_input_file_path() or '')
S = next((s for s in data['samples'] if inp.startswith(s)), None)
assert S, 'cannot match sample from input name %r' % inp
D = data['samples'][S]
CAT = {  # category -> name prefix
 'dopamine_dyld': 'int_jb_dyld_dopamine_check', 'syscall_gadget': 'int_syscall_gadget', 'sysfunc_dladdr_check': 'int_import_integrity_table_init',
 'hook_framework_names': 'int_hookfw_lists_init', 'dsc_path': 'int_dsc_path_build', 'self_image_ostekake': 'int_image_find_ostekake',
 'dyld4_internals': 'int_dyld4_inspect', 'dyld_lookup_section': 'int_dyld_lookup_section', 'codesign_cert': 'int_codesign_cert_appstore_check',
 'text_names': 'int_text_locate', 'objc_trampolines': 'int_objc_trampoline_region', 'report_selectors': 'int_report_selector',
 'config_files': 'int_config_path', 'stub_library': 'int_stub_library_state', 'shhash': 'int_report_url_shhash', 'dyld_env': 'int_dyld_env_check',
 'codesign_allocate': 'int_jb_file_list', 'whitelist': 'int_whitelist', 'bi_parser': 'int_bi_parse_BI1', 'bi_store_ctor': 'int_bi_store',
 'dyld_stub_binder': 'int_exe_lazy_bind_via_stub_binder', 'mig_vm_protect': 'int_mig_mach_vm_protect', 'mig_vm_write': 'int_mig_mach_vm_write',
 'xxhash_impl': 'int_xxh64_impl', 'objc_imp_dladdr_check': 'int_objc_imp_location_check', 'objc_imp_lookup': 'int_objc_get_imp',
 'vm_exec_region_scanner': 'int_vm_exec_region_scanner', 'vm_region_64_user': 'int_vm_region64_user', 'vm_region_recurse_user': 'int_vm_region_recurse_user',
 'objc_swizzle_installer': 'int_objc_swizzle_installer', 'private_import_setup': 'int_private_import_setup', 'codesig_parser': 'int_codesig_magic_table', 'sha256': 'int_sha256',
}
# verified-by-hand names (laserx 70.888 addresses)
MANUAL = {'laserx': {
 0x12F27C: 'promon_boot_apply_patches', 0x131704: 'promon_entry', 0x2DEF6C: 'setup_private_imports', 0x1C0660: 'XXH64_entry',
 0x1BE820: 'XXH64_impl', 0x3B0164: 'BiStore_ctor', 0x3B0284: 'BiStore_parse_BI1', 0x3B060C: 'BiStore_get_record',
 0x3B058C: 'bi_apply_type3_patches', 0x3A0828: 'patch_qword', 0x3A0714: 'vm_write_with_reprotect', 0x3A061C: 'vm_region_recurse_find',
 0x3B0B24: 'bi_get_type6_got_names', 0x3B0B78: 'bi_get_type2_exe_binds', 0x3B0AC4: 'bi_get_type5_exe_lazy_map',
 0x3017A4: 'exe_bind_from_type2', 0x303A24: 'ExeBinder_ctor', 0x305C94: 'ExeLazyBinder_ctor', 0x3031A8: 'exe_binder_select',
 0x4A0350: 'image_import_map_build', 0x4A03E0: 'macho_find_dyldinfo_or_chained', 0x4A0B74: 'import_map_from_bi_type6',
 0x1E2B94: 'import_integrity_table_init', 0x1E20F4: 'import_integrity_table_add', 0x4C9A48: 'jb_dyld_dopamine_check',
 0x763C5C: 'find_dyld_header_in_dsc', 0x344458: 'syscall_gadget_locate', 0x345548: 'syscall_gadget_verify',
 0x7655F4: 'image_info_parse', 0x763ED8: 'find_self_image', 0x764F4C: 'image_find_ostekake', 0x764CFC: 'dsc_path_build',
 0x3540BC: 'codesign_cert_chain_appstore_check', 0x8745BC: 'hookfw_lists_init', 0x8763F0: 'hookfw_dlsym_probe',
 0x2018E4: 'objc_imp_location_check', 0x147014: 'objc_imp_in_main_exe', 0x14742C: 'objc_get_imp', 0x765538: 'path_is_main_exe',
 0x3342E8: 'vm_exec_region_scan', 0x333F28: 'is_objc_trampoline_region', 0xAAF38: 'mig_mach_vm_protect', 0x357AAC: 'mig_mach_vm_write',
 0x402D7C: 'rasp_ctx_get_shared', 0x5FEB88: 'bi_salsa_init', 0x5FEFB4: 'bi_salsa_xor_at', 0x5FEC48: 'bi_salsa_xor',
 0x2C81C4: 'bi_key_blob', 0x2C8278: 'bi_nonce_blob', 0x77E008: 'rasp_fatal'}}
def setname(ea, n, cmt=None):
    for a in (ea, idc.get_name_ea_simple('deobf_%X' % ea)):
        if a in (None, idc.BADADDR): continue
        cur = ida_name.get_name(a) or ''
        if a == ea and (cur.startswith('sub_') or cur.startswith('int_') or cur == '' or cur.startswith('nullsub')):
            ida_name.set_name(a, n, ida_name.SN_NOWARN | ida_name.SN_FORCE)
        if cmt: idc.set_func_cmt(a, cmt, 1)
cnt = 0
for cat, fs in D['functions'].items():
    for f, ev in fs.items():
        ea = int(f, 16)
        setname(ea, '%s_%X' % (CAT.get(cat, 'int_' + cat), ea), '[rasp-integrity] %s: %s' % (cat, ', '.join(ev)[:300])); cnt += 1
for ea, n in MANUAL.get(S, {}).items(): setname(ea, n); cnt += 1
th = D['text_xxh64']
if th['hash_entry']:
    setname(int(th['hash_entry'], 16), 'XXH64_entry')
for c in th['checks']:
    idc.set_cmt(int(c['site'], 16), 'TEXT-HASH: XXH64(__text %s+%s, seed=%s) == %s  [descriptor %s via slot %s - key(%s)=%s] verified=%s' % (
        th['range'][0], th['range'][1], c['seed'], c['expected'], c['descriptor'], c['slot'], c['key_fn'], c['key'], c['verified']), 0)
for c in D['encrypted_direct_calls']:
    idc.set_cmt(int(c['site'], 16), 'ENC-CALL: slot %s - key(%s)=%s -> %s' % (c['slot'], c['key_fn'], c['key'], c['target']), 0)
ci = D['bi_txt']['cipher']
for k, n in (('keyfn', 'bi_key_blob'), ('noncefn', 'bi_nonce_blob'), ('initfn', 'bi_salsa_init'), ('xorfn', 'bi_salsa_xor_at')):
    setname(int(ci[k], 16), n)
print('[rasp-integrity] %s: %d names/comments applied' % (S, cnt))
