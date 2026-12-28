# WM — المرحلة 1: منع تشغيل البرامج من النواة

- `driver/`  تعريف WDM (C). المنطق المستقل في `wm_policy.h`.
- `abi/`     بنية البيانات المشتركة مع خدمة Rust.
- `tests/`   اختبارات منطق النواة على أي جهاز.

## الاختبار
    cargo test
    gcc -Wall -Wextra -Werror -fsanitize=address,undefined tests/policy_test.c -o t && ./t

## بناء التعريف (لم يُبنَ ولم يُجرَّب بعد)
Visual Studio + WDK، مشروع Empty WDM Driver:
- أضف `driver.c` و `wm_policy.h`
- Linker: `/INTEGRITYCHECK` واربط `wdmsec.lib`
- فعّل Code Analysis و Driver Verifier

التجربة على جهاز افتراضي فقط مع test signing:
    sc create WmAgent type= kernel binPath= C:\wm\WmAgent.sys
    sc start WmAgent
    sc stop WmAgent

## التوقيع للتجربة (مجاني، لجهاز اختبار فقط)
على جهاز البناء (PowerShell بصلاحية مدير):
    $c = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=WM Test" -CertStoreLocation Cert:\LocalMachine\My
    signtool sign /fd sha256 /sm /sha1 $($c.Thumbprint) WmAgent.sys
    Export-Certificate -Cert $c -FilePath wmtest.cer
على جهاز الاختبار (بعد تعطيل Secure Boot):
    certutil -addstore Root wmtest.cer
    certutil -addstore TrustedPublisher wmtest.cer
    bcdedit /set testsigning on
    verifier /standard /driver WmAgent.sys
    shutdown /r /t 0

## حدود هذه المرحلة
- اسم 8.3 المختصر أو رابط صلب باسم آخر يتجاوز المنع.
- تجاهل حالة الأحرف يشمل ASCII فقط.
- المطابقة بالاسم فقط، فإعادة تسمية الملف تتجاوزها (التالي: hash أو توقيع).
- السياسة لا تبقى بعد إعادة التشغيل.
- لا يوجد بعد خدمة أو خادم أو سجل تدقيق.

## المرحلة 2: إرسال السياسة
    cargo build --release          # على ويندوز
    wm-agent.exe rules.txt         # بصلاحية مدير، اسم ملف تنفيذي في كل سطر
بعد: ليست خدمة Windows، ولا تسجل عمليات الحظر.
