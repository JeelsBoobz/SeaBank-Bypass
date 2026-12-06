package com.jeelsboobz.seabankbypass;

import java.util.Arrays;
import java.util.List;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class MainHook implements IXposedHookLoadPackage {

    public final static List<String> hookPackages = Arrays.asList(
            "id.co.bankbkemobile.digitalbank");

    @Override
    public void handleLoadPackage(final XC_LoadPackage.LoadPackageParam lpparam) {
        if (!hookPackages.contains(lpparam.packageName)) {
            return;
        }
        try {
            BypassHooks.install(lpparam.classLoader);
        } catch (Throwable t) {
            XposedBridge.log("[SeaBankRiskBypass] install failed: " + t);
            XposedBridge.log(t);
        }
    }
}
