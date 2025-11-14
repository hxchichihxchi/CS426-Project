import hashlib, time, argparse, csv

PASSWORDS_FILE = "passwords.txt"
DICTIONARY_FILE = "dictionary.txt"
OUTPUT_FILE = "cracked.csv"

# SHA1 Hashing Function
def sha1_hex(s: str) -> str:
    return hashlib.sha1(s.encode('utf-8')).hexdigest()

# Loading Target Passwords
def load_targets(path):
    targets = {}
    with open(path, 'r', encoding='utf-8') as f:
        for line in f:
            parts = line.strip().split()
            if len(parts) >= 2:
                uid, h = parts[0], parts[1].lower()
                targets.setdefault(h, []).append(uid)
    return targets

# Save Cracked Passwords to CSV file
def save_results(cracked):
    with open(OUTPUT_FILE, 'w', newline='', encoding='utf-8') as f:
        w = csv.writer(f); w.writerow(['user_id','hash','plain'])
        for uid,h,plain in cracked: w.writerow([uid,h ,plain])

"""
Dictionary Attack
"""
def stage_dictionary(target_hashes, dict_path, cracked):
    print("Starting Dictionary Attack")
    t0 = time.time(); found = 0
    with open(dict_path, 'r', encoding='utf-8', errors='ignore') as f:
        for raw in f:
            w = raw.strip().lower()
            h = sha1_hex(w)
            if h in target_hashes:
                for uid in target_hashes.pop(h):
                    cracked.append((uid,h,w))
                    found += 1
                    print(f"[CRACKED] User {uid}: {w}", flush=True) # CL Output
                    write_crack(uid, h, w)                          # Writing to CSV
            if not target_hashes:
                break
    print(f"[Dictionary Completed] found {found} in {time.time()-t0:.2f}s")

"""
Digit-Only Attack
"""
def stage_digits(target_hashes, cracked, max_len=6):
    print("Starting Digits-Only Attack")
    t0 = time.time(); found = 0
    for L in range(1, max_len+1):
        for i in range(10**L):
            s = str(i).zfill(L); h = sha1_hex(s)
            if h in target_hashes:
                for uid in target_hashes.pop(h):
                    cracked.append((uid,h,s))
                    found += 1
                    print(f"[CRACKED] User {uid}: {s}", flush=True) # CL Output
                    write_crack(uid, h, s)                          # Writing to CSV
            if not target_hashes:
                break
        if not target_hashes:
            break
    print(f"[Digit-Only Completed] found {found} in {time.time()-t0:.2f}s")

"""
Alphanumeric Attack
"""
def stage_alphanumeric(target_hashes, cracked, dict_path=DICTIONARY_FILE, max_digits = 3): 
    print("Starting Alphanumeric Attack")
    t0 = time.time(); found = 0
    with open(dict_path, 'r', encoding='utf-8', errors='ignore') as f:
            
        limit_words = 5000   # change this number to test more/less words
        count = 0

        for raw in f:
            count += 1
            if count > limit_words:
                break

            word = raw.strip().lower()
            if not word:
                continue
            # Long Word Edge Case
            if len(word) > 20:
                continue

            # try suffix length 0 (plain word) first
            cand = word
            h = sha1_hex(cand)
            if h in target_hashes:
                for uid in target_hashes.pop(h):
                    cracked.append((uid, h, cand))
                    print(f"[CRACKED] User {uid}: {cand}", flush=True)
                    write_crack(uid, h, cand)
                    found += 1
                if not target_hashes:
                    break

            # now try numeric suffixes length 1..max_digits
            for d in range(1, max_digits+1):
                limit = 10 ** d
                for i in range(limit):
                    suffix = str(i).zfill(d)
                    cand = word + suffix
                    h = sha1_hex(cand)
                    if h in target_hashes:
                        for uid in target_hashes.pop(h):
                            cracked.append((uid, h, cand))
                            print(f"[CRACKED] User {uid}: {cand}", flush=True)
                            write_crack(uid, h, cand)
                            found += 1
                        if not target_hashes:
                            break
                if not target_hashes:
                    break
            if not target_hashes:
                break
    print(f"[Alphanumeric Completed] found {found} in {time.time()-t0:.2f}s", flush=True)

"""
Prioritized Prefixes
(Testing Common Number sequences that can be prefix)
"""
def stage_prefix(target_hashes, cracked, dict_path=DICTIONARY_FILE):
    prefixes = ["123","1234","007","01","1","12","99","2020","2021","2022","2023","1990","2000"]
    prefixes += [str(y) for y in range(0, 9999)]
    found = 0; t0 = time.time()
    print("[*] Stage: prioritized-prefixes", flush=True)
    with open(dict_path, 'r', encoding='utf-8', errors='ignore') as f:
        for raw in f:
            w = raw.strip().lower()
            if not w: continue
            for pref in prefixes:
                cand = pref + w
                h = sha1_hex(cand)
                if h in target_hashes:
                    for uid in target_hashes.pop(h):
                        cracked.append((uid,h,cand))
                        print(f"[CRACKED] User {uid}: {cand}", flush=True)
                        write_crack(uid, h, cand)
                        found += 1
            if not target_hashes:
                break
    print(f"[prioritized-prefixes] found {found} in {time.time()-t0:.2f}s", flush=True)

"""
Two Word Combination
(Combining two words that may be found in the dictionary)
"""
def stage_two_word_combos(target_hashes, cracked, dict_path=DICTIONARY_FILE, top_k = 300):
    print("Starting Two-Word Combination Attack")
    t0 = time.time(); found = 0
    top_words = []
    with open(dict_path, 'r', encoding='utf-8', errors='ignore') as f:
        for i, raw in enumerate(f):
            if i >= top_k: break
            w = raw.strip().lower()
            if w: top_words.append(w)

    for w1 in top_words:
        # Duplicated Words
        cand = w1 + w1
        h = sha1_hex(cand)
        if h in target_hashes:
            for uid in target_hashes.pop(h):
                cracked.append((uid,h,cand))
                print(f"[CRACKED] User {uid}: {cand}", flush=True)
                write_crack(uid, h, cand)
                found += 1
            if not target_hashes:
                break

        # Word 1 and Word 2
        for w2 in top_words:
            cand = w1 + w2
            h = sha1_hex(cand)
            if h in target_hashes:
                for uid in target_hashes.pop(h):
                    cracked.append((uid,h,cand))
                    print(f"[CRACKED] User {uid}: {cand}", flush=True)
                    write_crack(uid, h, cand)
                    found += 1
                if not target_hashes:
                    break
        if not target_hashes:
            break

    print(f"[Two-Word Combos Completed] found {found} in {time.time()-t0:.2f}s", flush=True)

def write_crack(uid, h, plain, csv_path=OUTPUT_FILE):
    with open(csv_path, 'a', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow([uid,h,plain])

def main(stage=None):
    targets = load_targets(PASSWORDS_FILE)
    total = sum(len(v) for v in targets.values())
    target_hashes = dict(targets)
    cracked = []

    # Prepares clean output CSV for each run
    with open(OUTPUT_FILE, 'w', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow(['user_id','hash','plain'])

    if stage in (None, 'dict'):
        stage_dictionary(target_hashes, DICTIONARY_FILE, cracked)
    if stage in (None, 'digits') and target_hashes:
        stage_digits(target_hashes, cracked, max_len=8)
    if stage in (None, 'alnum') and target_hashes:
        stage_alphanumeric(target_hashes, cracked, dict_path=DICTIONARY_FILE, max_digits = 4)   # Adjust max_digits
    if stage in (None, 'prefix') and target_hashes:
        stage_prefix(target_hashes, cracked, dict_path=DICTIONARY_FILE)
    if stage in (None, 'twowc') and target_hashes:
        stage_two_word_combos(target_hashes, cracked, dict_path=DICTIONARY_FILE, top_k = 50000)  # Adjust top_k

    print(f"[ATTACK CONCLUDED] Cracked {len(cracked)}/{total}")
    save_results(cracked)

if __name__ == "__main__":
    p = argparse.ArgumentParser(); p.add_argument('--stage', default=None)
    args = p.parse_args(); main(stage=args.stage)