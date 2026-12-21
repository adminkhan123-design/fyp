# Viva Guide — URL Threat Detection and Cybersecurity Analysis System
## Simple Urdu Explanation + English Technical Terms

---

## 1. Project ek line mein

Ye system user se ek website URL leta hai, us URL ko check karta hai ke woh
**Normal** lagta hai ya **Suspicious** (shak wala), phir **Risk Score (0–100)**,
**Risk Level**, wajah (indicators) aur ek report deta hai.

Important baat jo professor ko zaroor bolni hai:

> "Sir, ye system website ko open nahi karta. Ye sirf URL ke text ko offline
> analyse karta hai. Normal result ka matlab guaranteed safe nahi hota, aur
> Suspicious ka matlab proven malicious nahi hota. Ye ek warning system hai."

Ye ek line tumhein bohat professional dikhayegi.

---

## 2. Poora Structure — 5 Files

| File | Kaam simple Urdu mein |
|---|---|
| `url_dataset.csv` | Examples ki list. Har URL ke saath label: `0 = Normal`, `1 = Suspicious`. Total 440 URLs, 220 Normal aur 220 Suspicious. |
| `train_model.py` | Dataset parh kar Machine Learning model ko train karta hai, accuracy check karta hai, phir model ko `url_model.pkl` mein save karta hai. |
| `url_model.pkl` | Trained model ki saved file. GUI isay load karke prediction karti hai. |
| `url_checker.py` | Project ka dimagh. URL validation, rule-based checks, risk score, ML prediction aur history save karna — sab yahan hai. |
| `gui_app.py` | Woh window jo tum screen par dekhte ho. URL likhne ki jagah, Analyse button, report aur history table. |
| `analysis_history.db` | SQLite database. Har analysis yahan save hota hai taake history nazar aaye. |

Yaad rakhne ka asaan tareeqa:
**Dataset sikhaata hai → Model seekhta hai → Checker faisla karta hai → GUI dikhaati hai.**

---

## 3. Jab user URL deta hai to andar kya hota hai? (Flow)

1. **Input** — User GUI mein URL likhta hai, maslan `www.google.com`.
2. **Normalization** — Agar `https://` na likha ho to system khud laga deta hai.
   `www.google.com` ban jata hai `https://www.google.com`.
3. **Validation** — Check hota hai: URL khaali to nahi? Spaces to nahi?
   Domain sahi format mein hai? Agar ghalat ho to error message aata hai.
4. **Rule-based Analysis** — Fixed cybersecurity rules se URL check hota hai
   (neeche detail hai). Har shak wali cheez par points milte hain.
5. **Machine Learning Prediction** — Trained model URL ko dekh kar batata hai
   ke kitne percent chance hai ke ye Suspicious hai.
6. **Combined Risk Score** — Dono results mil kar final score banta hai.
7. **Result + Report** — Normal/Suspicious, Risk Level, indicators aur warning.
8. **History** — Result database mein save ho jata hai.

Professor agar flow pooche to yehi 8 steps bolne hain.

---

## 4. Rule-Based Checks kya hain?

Rule-based matlab: **insaan ke banaye hue fixed rules**. System har rule par
URL ko check karta hai. Jo rule match ho, us ke points risk score mein add ho jate hain.

| Check | Kyun shak hota hai? | Points |
|---|---|---|
| HTTP hai, HTTPS nahi | Data secure nahi hota, phishing sites aksar HTTP use karti hain | +15 |
| Domain ki jagah IP address | Asli companies naam use karti hain, attackers IP chhupa kar use karte hain | +25 |
| Punycode `xn--` | Ye asli domain jaisa dikhne ki trick ho sakti hai | +20 |
| URL mein `@` symbol | `@` ke baad wala hissa asal destination hota hai, pehle wala dhoka | +20 |
| Bohat lamba URL | Attacker asal domain ko lambe text mein chhupata hai | +10 |
| Domain mein bohat hyphens `-` | Maslan `paypal-secure-login-verify` | +10 |
| Bohat subdomains | Maslan `login.google.com.evil-site.xyz` | +10 |
| Shortener link (bit.ly waghera) | Asal website chhupi hoti hai | +15 |
| Risky extension `.xyz`, `.top`, `.click` | Sasti extensions phishing mein zyada use hoti hain | +8 |
| Suspicious keywords: login, verify, password, free, prize | Phishing URLs mein ye alfaaz aam hain | har keyword +5 |
| Brand naam ghalat domain mein | `paypal` likha hai lekin domain `paypal.com` nahi hai | +25 |

Example: `http://paypal-secure-login-verify.xyz/login/update`
- HTTP: +15, hyphens: +10, `.xyz`: +8, keywords: +20, brand ghalat domain mein: +25
- **Rule score = 78/100** → bohat suspicious.

Example: `www.google.com`
- Koi rule match nahi hua → **Rule score = 0/100** → bilkul saaf.

---

## 5. Machine Learning wala hissa

### Dataset
Model ko seekhne ke liye examples chahiye hote hain. `url_dataset.csv` mein
440 labelled URLs hain: 220 Normal (label 0), 220 Suspicious (label 1).
Dataset balanced hai, matlab dono classes barabar hain.

### TF-IDF kya hai?
Computer alfaaz ko direct nahi samajhta, usay numbers chahiye hote hain.
**TF-IDF** URL ke text ko numbers mein badalta hai. Hum **character n-grams**
use karte hain, matlab URL ko chhote chhote tukron mein tortay hain,
maslan `login` se `log`, `ogi`, `gin` jaise patterns bante hain.
Jo pattern suspicious URLs mein baar baar aaye, model usay pehchan leta hai.

Simple alfaaz mein professor ko bolo:
> "TF-IDF converts URL text into numerical features so the model can learn
> patterns from examples."

### Logistic Regression kya hai?
Ye ek **classification algorithm** hai. Classification matlab cheezon ko
groups mein baantna. Hamare paas 2 groups hain: Normal aur Suspicious,
is liye ye **binary classification** hai. Model probability deta hai,
maslan "8.2% suspicious" ya "92.5% suspicious".

Kyun choose kiya? Kyunke ye simple hai, fast hai, chhote dataset par acha
kaam karta hai, aur is ka result explain karna asaan hai.

### Training aur Testing
Dataset ko 2 hisson mein baanta jata hai:
- **Training data (330 URLs, 75%)** — model in se seekhta hai.
- **Testing data (110 URLs, 25%)** — ye model ne pehle nahi dekhe hote.
  In par check hota hai ke model naye URLs par kitna sahi hai.

Isay **train-test split** kehte hain. Agar saara data training mein use kar
lein to accuracy jhooti zyada aayegi, is liye testing alag rakhtay hain.

### Accuracy, Precision, Recall, F1
- **Accuracy** — total predictions mein se kitne percent sahi hue.
  Hamare test mein **96.36%** aayi (110 mein se 106 sahi).
- **Precision** — jin URLs ko model ne Suspicious kaha, un mein se kitne
  waqai suspicious thay. Zyada precision = kam false alarm.
- **Recall** — jitne asal suspicious URLs thay, model ne un mein se kitne
  pakray. Zyada recall = kam suspicious URLs chootay.
- **F1-score** — precision aur recall ka balance, ek hi number mein.
- **Confusion Matrix** — ek table jo dikhati hai: kitne sahi Normal,
  kitne sahi Suspicious, kitne ghalat. Hamari matrix:
  `[[55, 0], [4, 51]]` matlab 55 Normal sahi, 51 Suspicious sahi,
  4 suspicious URLs model se choot gaye (false negatives), 0 false alarm.

### Model save karna
Training ke baad model `url_model.pkl` file mein save ho jata hai
(**joblib** library se). Is ka faida: har dafa dobara train nahi karna parta.
GUI start hotay hi saved model load kar leti hai.

---

## 6. Final Risk Score ka formula

```
Final Score = 55% Rule-based Score + 45% ML Suspicious Probability
```

- Score **50 ya zyada** → **Suspicious URL**
- Score **50 se kam** → **Normal URL**
- Risk Level: 0–24 Low, 25–49 Medium, 50–74 High, 75–100 Critical

Tumhare Google wale test mein:
- Rule score = 0, ML suspicious probability = 8.2%
- Final = 0.55 × 0 + 0.45 × 8.2 = **4/100, Low, Normal URL** ✔

Dono tareeqay kyun milaye? Rules woh cheezein pakartay hain jo hum pehle se
jante hain, aur ML woh patterns seekhta hai jo dataset mein hain. Dono mil
kar akelay se zyada mazboot hain. Isay **hybrid approach** kehte hain —
ye lafz viva mein zaroor use karna.

---

## 7. GUI aur History

- GUI **Tkinter** se bani hai, jo Python ki apni built-in library hai,
  alag se install nahi karni parti.
- History **SQLite** database mein save hoti hai. SQLite ek chhoti si
  database file hoti hai, server ki zaroorat nahi.
- **Export Report** button analysis ko `.txt` file mein save karta hai.

---

## 8. Professor ke mumkin sawal aur jawab

**Q1. Tumhara project kya karta hai?**
Ye system URL ko analyse karke batata hai ke woh Normal hai ya Suspicious,
risk score aur wajah ke saath, taake user phishing links se bach sake.

**Q2. Phishing kya hoti hai?**
Jab attacker asli website jaisi nakli website bana kar user ka password ya
bank details chura leta hai. Nakli link aksar asli jaisa lagta hai.

**Q3. Sirf rules kyun nahi, ML kyun add kiya?**
Rules fixed hote hain, attacker un se bach sakta hai. ML examples se naye
patterns seekhta hai. Dono ka hybrid approach zyada reliable hai.

**Q4. TF-IDF kyun use kiya?**
Kyuke ML model text nahi, numbers samajhta hai. TF-IDF URL ke character
patterns ko numeric features mein badalta hai.

**Q5. Logistic Regression kyun, koi aur algorithm kyun nahi?**
Ye binary classification ke liye simple, fast aur explainable hai, aur
chhote dataset par acha perform karta hai. Future mein Random Forest waghera
compare kar sakte hain.

**Q6. Dataset kahan se liya?**
Ye ek demonstration dataset hai jo project ke liye tayyar kiya gaya:
220 normal aur 220 suspicious pattern URLs. Real deployment ke liye
PhishTank ya Kaggle jaise baray licensed datasets use honge.

**Q7. Accuracy kitni hai? Kya ye real world mein bhi itni hogi?**
Test data par 96.36% aayi. Lekin ye demonstration dataset ka result hai,
real-world performance ka dawa nahi kiya ja sakta. Baray aur real dataset
par accuracy mukhtalif hogi. (Ye honest jawab professor ko impress karega.)

**Q8. Kya tumhara system website ko visit karta hai?**
Nahi sir, ye sirf URL text ko offline analyse karta hai. Suspicious website
ko open karna khud khatarnak ho sakta hai, is liye hum visit nahi karte.

**Q9. Agar model ghalat prediction de to?**
Do ghaltiyan ho sakti hain: false positive (normal ko suspicious kehna) aur
false negative (suspicious ko normal kehna). Isi liye hum sirf ML par nahi,
rules ke saath combined score use karte hain, aur warning bhi dete hain ke
Normal ka matlab guaranteed safe nahi.

**Q10. Risk score kaise banta hai?**
55% rule-based score aur 45% ML probability mila kar. 50 se zyada ho to
Suspicious, kam ho to Normal.

**Q11. History kahan save hoti hai?**
SQLite database file `analysis_history.db` mein, date, time, URL, result
aur risk score ke saath.

**Q12. Is project ki limitations kya hain?**
Dataset chhota aur demonstration hai, system sirf URL text dekhta hai,
website ka content, domain age (WHOIS) ya SSL certificate check nahi karta.

**Q13. Future work kya hai?**
Bara real dataset, WHOIS domain-age check, SSL check, blacklist APIs
(Google Safe Browsing), browser extension aur real-time monitoring.

**Q14. HTTPS hone ka matlab website safe hai?**
Nahi. Aaj kal phishing sites bhi HTTPS use karti hain. HTTPS sirf connection
ko encrypt karta hai, website ke asli hone ki guarantee nahi deta. Isi liye
hum sirf HTTPS par depend nahi karte, baqi checks bhi karte hain.

---

## 9. Presentation ki 2-minute script (English, yaad kar lo)

> "Assalam-o-Alaikum. My project is the URL Threat Detection and
> Cybersecurity Analysis System. Phishing attacks are increasing, and many
> users cannot identify a fake link. My system takes a URL from the user,
> validates its format, and analyses it using two methods: rule-based
> cybersecurity checks and a Machine Learning model trained with TF-IDF and
> Logistic Regression. It combines both results into a risk score from 0 to
> 100 and classifies the URL as Normal or Suspicious, with clear reasons.
> The system works offline, stores analysis history in SQLite, and provides
> a user-friendly GUI built in Tkinter. On our demonstration dataset, the
> model achieved 96.36% accuracy. Thank you."

---

## 10. Demo ke liye test URLs

GUI mein ye ek ek karke test karo aur result dekho
(suspicious walay sirf paste karne hain, browser mein kabhi open nahi karne):

1. `www.google.com` → Normal, Low risk
2. `https://www.wikipedia.org` → Normal, Low risk
3. `http://paypal-secure-login-verify.xyz/login/update` → Suspicious, Critical
4. `http://192.168.10.5/login/verify/account` → Suspicious, High/Critical
5. `bit.ly/free-prize` → Suspicious side par jana chahiye
