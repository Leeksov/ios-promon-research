import os,sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attest_emu, attest_gen as G
ch=bytes(range(32)); nonce8=bytes.fromhex('0011223344556677')
oracle,cap=attest_emu.make_mac_oracle('laserx', ch, nonce8, pid=1685, fix_q8=0x6b1c0b00)
tok_emu=bytes.fromhex(cap['token'])
q8=int(cap['dissect']['q8_recovered'],16)
tok_gen=G.generate(ch, nonce8, q8, secret_rec2=G.REC2_SUPERCELL, mac_oracle=oracle)
R=sys.stderr
print("DEMO challenge      :",ch.hex(),file=R)
print("DEMO nonce8         :",nonce8.hex()," q8:",hex(q8),file=R)
print("DEMO emulated token :",tok_emu.hex(),file=R)
print("DEMO generated token:",tok_gen.hex(),file=R)
print("DEMO FULL 80B match :",tok_emu==tok_gen,file=R)
print("DEMO prefix48 match :",tok_emu[:48]==G.build_prefix48(ch,nonce8,q8),file=R)
