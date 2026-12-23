RYDEX CUSTOMER PWA - UPDATED PACKAGE

මෙම ZIP එක GitHub Pages හරහා HTTPS වෙබ් අඩවියක් ලෙස publish කළ හැකි PWA frontend එකකි.

ඇතුළත් කළ සංශෝධන:
- Logo path නිවැරදි කර assets/rydex-logo.png ලෙස සකසා ඇත.
- සේවා ප්‍රදේශ dropdown: ගාල්ල අවට, ගාල්ල, ඇල්පිටිය, මාපලගම, තල්ගස්ල.
- Neon green animation සහ dark premium background.
- Created by Damiru Pasanmith footer.
- manifest icons 192/512, service worker cache v4 සහ install prompt.
- Backend source එක backend_app.py ලෙස ඇතුළත්.

PUBLISH:
1. ZIP එක extract කරන්න.
2. GitHub-ல் public repository உருவாக்கவும்.
3. இந்த ZIP-இல் உள்ள எல்லா files/folders-ஐ repository root-க்கு upload செய்யவும்.
4. Settings > Pages > Deploy from a branch > main > /(root) > Save.
5. HTTPS URL-ஐ திறக்கவும். Chrome-ல் ⋮ > Install app அல்லது Add to Home screen தேர்வு செய்யவும்.

වැදගත්:
- HTTPS/localhost නැතිනම් PWA install නොවිය හැක.
- Backend URL app.js හි API variable එකට ඔබේ සත්‍ය HTTPS API URL එක ලෙස සකස් කළ යුතුය.
- SMS OTP සඳහා Twilio credentials සහ backend hosting අවශ්‍යය.
- GitHub Pages frontend පමණක් host කරයි; Flask backend එක වෙනම server එකක host කළ යුතුය.
- සම්පූර්ණ production transport app එකක් ලෙස public launch කිරීමට පෙර security, privacy, location/maps, live dispatch, complaints, ratings, legal compliance පරීක්ෂා කරන්න.
