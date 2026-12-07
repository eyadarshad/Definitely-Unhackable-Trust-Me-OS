# Hardened Server Platform (HSP) — اردو آپریٹر کوئیک سٹارٹ گائیڈ
## (Concise Urdu Operator Quick-Start — Rocky Linux 9)

یہ گائیڈ سسٹم ایڈمنسٹریٹرز کے لیے HSP Rocky Linux 9 سرور کے روزمرہ استعمال، سکیورٹی چیک، اور بیک اپ بحالی کے اہم مراحل بیان کرتی ہے۔

### 1. سرور کی موجودہ حالت اور سکیورٹی چیک (System Status & OpenSCAP)
سرور کی صحت، SELinux، سروسز، ڈسک، اور سکیورٹی بیس لائن چیک کرنے کے لیے یہ کمانڈ چلائیں:
```bash
sudo hsp-status
sudo bash /opt/hsp/scripts/hsp-evidence-bundle.sh gw
```
اگر OpenSCAP یا `hsp-ctl` کسی لازمی کنٹرول پر `FAIL` دے تو اپڈیٹ کو پروڈکشن میں نہ لے جائیں۔

### 2. بنیادی سکیورٹی اصول (Core Security Rules)
- **Root SSH بند ہے:** ہمیشہ اپنے نام کے ایڈمن اکاؤنٹ (`hspadmin`) اور SSH Key کے ذریعے لاگ اِن کریں۔
- **SELinux کبھی بند نہ کریں:** کسی ایرر کی صورت میں `setenforce 0` ہرگز نہ چلائیں؛ بلکہ `ausearch -m avc` سے وجہ دیکھ کر کم سے کم اجازت والا رول شامل کریں۔

### 3. ایمرجنسی بریک گلاس اور صارف کی رسائی منسوخ کرنا (Break-Glass & Revocation)
- کسی ملازم کی رسائی فوری بند کرنے کے لیے:
  ```bash
  sudo bash /opt/hsp/scripts/hsp-breakglass.sh revoke-user <username>
  ```
- اگر SSH یا شناختی سرور دستیاب نہ ہو تو کونسول پر محفوظ کردہ آف لائن `hsp-breakglass` اکاؤنٹ استعمال کریں اور بعد میں آڈٹ لازمی کریں۔

### 4. انکرپٹڈ بیک اپ اور کلین وی ایم ریسٹور (Encrypted Backup & Restore)
```bash
# بیک اپ لینا (خفیہ کلید سرور سے باہر ہونی چاہیے)
sudo HSP_BACKUP_KEY_FILE=/mnt/usb-escrow/hsp-backup.key bash /opt/hsp/scripts/hsp-backup.sh gw /var/backups/hsp

# بیک اپ کی تصدیق اور بحالی
sudo HSP_BACKUP_KEY_FILE=/mnt/usb-escrow/hsp-backup.key bash /opt/hsp/scripts/hsp-restore.sh /var/backups/hsp/<backup-file>.tar.gz.enc --verify-only
```
بیک اپ کی خفیہ کلید (Encryption Key) ہمیشہ سرور سے الگ محفوظ مقام پر رکھیں۔
