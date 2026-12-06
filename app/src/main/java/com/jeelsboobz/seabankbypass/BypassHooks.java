package com.jeelsboobz.seabankbypass;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

/**
 * SeaBank (id.co.bankbkemobile.digitalbank) SPS bypass.
 *
 * Every installed app is treated as trusted: nothing is hidden from
 * PackageManager and no accessibility/package list is filtered. Instead the
 * callbacks that react to or report a verdict are swallowed, so the app
 * behaves as if no risky app is installed:
 *
 *   luncher.f$a#result       -> toast + kill (m4595)
 *   luncher.a#result         -> RiskDataManager.updateData
 *   security.b$a#pollResult  -> kill (m4595) + updateData(100/101)
 *
 * The last two are what upload MALWARE_DETECTED / SCREEN_SHARE_DETECTED to the
 * server, so blocking them also fakes a clean device.
 */
public final class BypassHooks {

    private static final String TAG = "[SeaBankRiskBypass] ";

    private static final Set<String> LOGGED =
            Collections.synchronizedSet(new HashSet<String>());

    private BypassHooks() {
    }

    public static void install(ClassLoader cl) {
        hook(cl, "com.shopee.bke.digitalbank.luncher.f$a", "result");
        hook(cl, "com.shopee.bke.digitalbank.luncher.a", "result");
        hook(cl, "com.shopee.bke.digitalbank.security.b$a", "pollResult");
        XposedBridge.log(TAG + "hooks installed");
    }

    private static void hook(ClassLoader cl, String className, String methodName) {
        Class<?> c = XposedHelpers.findClassIfExists(className, cl);
        if (c == null) {
            XposedBridge.log(TAG + "not found: " + className);
            return;
        }
        XposedBridge.hookAllMethods(c, methodName, new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                String key = param.method.getDeclaringClass().getName()
                        + "#" + param.method.getName();
                if (LOGGED.add(key)) {
                    XposedBridge.log(TAG + "blocked " + key);
                }
                param.setResult(null);
            }
        });
    }
}
