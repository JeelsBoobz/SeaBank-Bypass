package com.jeelsboobz.seabankbypass;

import android.content.pm.PackageManager;
import android.os.Debug;
import android.os.Process;
import android.os.SystemClock;

import java.io.File;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;

/**
 * SeaBank 3.56.0 (id.co.bankbkemobile.digitalbank) SPS bypass.
 *
 * Detection path:
 *   libshpssdk_bank.so (native) -> com.shopee.shpssdkbank.SHPSSDK
 *     -> SPSCallback.pollResult(SPSType)                [ROOT/EMULATOR/DEBUG/HOOK/INSTALL_RISK_APP]
 *     -> SPSResultCallback.result(List<SPSType>)        [same set, from getRiskAsync]
 *     -> SPSExtCallbackAdapter.pollResult(Map)          [100 malware / 101 screenshare]
 *   -> com.shopee.bke.digitalbank.security.b (m4605 event + m4595 kill in 1s)
 *
 * Strategy: never let a risk verdict reach the app callback layer, return empty
 * lists from the synchronous SDK getters, drop ext risk data, and arm a short
 * kill guard in case anything still calls finishAffinity/killProcess/exit.
 */
public final class BypassHooks {

    private static final String TAG = "[SeaBankBypass] ";
    private static final Set<Class<?>> HOOKED_CALLBACKS =
            Collections.synchronizedSet(new HashSet<Class<?>>());
    private static final Set<String> LOGGED_EVENTS =
            Collections.synchronizedSet(new HashSet<String>());

    /** kill guard window, ms */
    private static final long KILL_GUARD_MS = 300000L;
    private static volatile long sKillGuardUntil = 0L;

    private static final Set<String> RISK_PACKAGES = new HashSet<String>(Arrays.asList(
            // root managers / su
            "com.topjohnwu.magisk",
            "io.github.huskydg.magisk",
            "io.github.vvb2060.magisk",
            "com.kingroot.kinguser",
            "com.kingo.root",
            "com.noshufou.android.su",
            "com.noshufou.android.su.elite",
            "eu.chainfire.supersu",
            "com.koushikdutta.superuser",
            "com.thirdparty.superuser",
            "com.yellowes.su",
            "com.zachspong.temprootremovejb",
            "com.ramdroid.appquarantine",
            "com.ramdroid.appquarantinepro",
            "me.weishu.kernelsu",
            "me.weishu.kernelsu.next",
            "com.rifsxd.kernelsu",
            "com.rifsxd.ksunext",
            // hooking frameworks
            "org.lsposed.manager",
            "org.lsposed.lspatch",
            "io.github.lsposed.manager",
            "de.robv.android.xposed.installer",
            "de.robv.android.xposed",
            "org.meowcat.edxposed.manager",
            "com.saurik.substrate",
            // root cloakers / hiders
            "com.devadvance.rootcloak",
            "com.devadvance.rootcloakplus",
            "com.formyhm.hideroot",
            "com.formyhm.hiderootpremium",
            "com.amphoras.hidemyroot",
            "com.amphoras.hidemyrootadfree",
            "com.slcatlols.hidemyroot",
            // this module
            "com.jeelsboobz.seabankbypass"
    ));

    private BypassHooks() {
    }

    public static void install(ClassLoader cl) {
        hookSpsSdk(cl);
        hookSpsAdapters(cl);
        hookRiskData(cl);
        hookSystemProperties(cl);
        hookDebugger();
        hookFileChecks();
        hookClassLoader();
        hookPackageManager(cl);
        hookToasts(cl);
        hookKillGuard(cl);
        log("hooks installed");
    }

    // ------------------------------------------------------------------ SPS SDK

    private static void hookSpsSdk(ClassLoader cl) {
        try {
            final Class<?> sdk = XposedHelpers.findClass("com.shopee.shpssdkbank.SHPSSDK", cl);

            // Synchronous verdicts: empty list == nothing to report.
            hookAll(sdk, "getRiskSync", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    logOnce("getRiskSync -> []");
                    param.setResult(new ArrayList<Object>());
                }
            });
            hookAll(sdk, "getExtRiskSync", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    logOnce("getExtRiskSync -> []");
                    param.setResult(new ArrayList<Object>());
                }
            });

            // Asynchronous verdicts: neuter the callback's result() before it fires.
            hookAll(sdk, "getRiskAsync", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    blockCallbackArg(param, 1);
                }
            });
            hookAll(sdk, "getExtRiskAsync", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    blockCallbackArg(param, 1);
                }
            });

            // Registered poll callback (SPSCallback / SPSExtCallbackAdapter).
            final Class<?> builder = XposedHelpers.findClass("com.shopee.shpssdkbank.SHPSSDK$Builder", cl);
            hookAll(builder, "callback", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    blockCallbackArg(param, 0);
                }
            });
        } catch (Throwable t) {
            log("hookSpsSdk: " + t);
        }
    }

    /** Base adapter methods, in case some other callback class does not override them. */
    private static void hookSpsAdapters(ClassLoader cl) {
        try {
            Class<?> cbAdapter = XposedHelpers.findClass("com.shopee.shpssdkbank.SPSCallbackAdapter", cl);
            hookAll(cbAdapter, "pollResult", blockHook());
        } catch (Throwable t) {
            log("SPSCallbackAdapter: " + t);
        }
        try {
            Class<?> extAdapter = XposedHelpers.findClass("com.shopee.shpssdkbank.SPSExtCallbackAdapter", cl);
            hookAll(extAdapter, "pollResult", blockHook());
            hookAll(extAdapter, "pollGrayResult", blockHook());
        } catch (Throwable t) {
            log("SPSExtCallbackAdapter: " + t);
        }
    }

    private static void blockCallbackArg(XC_MethodHook.MethodHookParam param, int index) {
        if (param.args == null || param.args.length <= index || param.args[index] == null) {
            return;
        }
        blockCallback(param.args[index].getClass());
        armKillGuard();
    }

    /** Hooks result/pollResult/pollGrayResult declared on the concrete callback class. */
    private static void blockCallback(Class<?> callbackClass) {
        if (callbackClass == null || callbackClass == Object.class) {
            return;
        }
        if (!HOOKED_CALLBACKS.add(callbackClass)) {
            return;
        }
        try {
            for (Method m : callbackClass.getDeclaredMethods()) {
                String name = m.getName();
                if (!"result".equals(name)
                        && !"pollResult".equals(name)
                        && !"pollGrayResult".equals(name)) {
                    continue;
                }
                if (m.getParameterTypes().length != 1) {
                    continue;
                }
                XposedBridge.hookMethod(m, blockHook());
            }
        } catch (Throwable t) {
            log("blockCallback " + callbackClass.getName() + ": " + t);
        }
    }

    private static XC_MethodHook blockHook() {
        return new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                logOnce("blocked " + methodName(param));
                armKillGuard();
                param.setResult(null);
            }
        };
    }

    private static String methodName(XC_MethodHook.MethodHookParam param) {
        try {
            return param.method.getDeclaringClass().getSimpleName() + "#" + param.method.getName();
        } catch (Throwable t) {
            return "?";
        }
    }

    private static void logOnce(String msg) {
        if (LOGGED_EVENTS.add(msg)) {
            log(msg);
        }
    }

    // ------------------------------------------------------------- risk data UI

    private static void hookRiskData(ClassLoader cl) {
        try {
            Class<?> rdm = XposedHelpers.findClass(
                    "com.shopee.bke.digitalbank.container.user.risk.RiskDataManager", cl);
            Class<?> extType = XposedHelpers.findClass("com.shopee.shpssdkbank.SPSExtType", cl);
            XposedHelpers.findAndHookMethod(rdm, "updateData", int.class, extType, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    int type = (Integer) param.args[0];
                    // 100 malware list, 101 screenshare, 199 gray screenshare
                    if (type == 100 || type == 101 || type == 199) {
                        armKillGuard();
                        param.setResult(null);
                    }
                }
            });
        } catch (Throwable t) {
            log("hookRiskData: " + t);
        }
    }

    // ------------------------------------------------------- environment masks

    private static void hookSystemProperties(ClassLoader cl) {
        XC_MethodHook getHook = new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                String key = (String) param.args[0];
                String fake = fakeProp(key);
                if (fake != null) {
                    param.setResult(fake);
                }
            }
        };
        XC_MethodHook getIntHook = new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                String fake = fakeProp((String) param.args[0]);
                if (fake != null) {
                    param.setResult(Integer.parseInt(fake));
                }
            }
        };
        XC_MethodHook getLongHook = new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                String fake = fakeProp((String) param.args[0]);
                if (fake != null) {
                    param.setResult(Long.parseLong(fake));
                }
            }
        };
        XC_MethodHook getBoolHook = new XC_MethodHook() {
            @Override
            protected void afterHookedMethod(MethodHookParam param) {
                String fake = fakeProp((String) param.args[0]);
                if (fake != null) {
                    param.setResult("1".equals(fake) || "true".equalsIgnoreCase(fake));
                }
            }
        };
        try {
            XposedHelpers.findAndHookMethod("android.os.SystemProperties", cl,
                    "get", String.class, getHook);
            XposedHelpers.findAndHookMethod("android.os.SystemProperties", cl,
                    "get", String.class, String.class, getHook);
            XposedHelpers.findAndHookMethod("android.os.SystemProperties", cl,
                    "getInt", String.class, int.class, getIntHook);
            XposedHelpers.findAndHookMethod("android.os.SystemProperties", cl,
                    "getLong", String.class, long.class, getLongHook);
            XposedHelpers.findAndHookMethod("android.os.SystemProperties", cl,
                    "getBoolean", String.class, boolean.class, getBoolHook);
        } catch (Throwable t) {
            log("hookSystemProperties: " + t);
        }
    }

    private static String fakeProp(String key) {
        if (key == null) {
            return null;
        }
        switch (key) {
            case "ro.debuggable":
                return "0";
            case "ro.secure":
                return "1";
            case "ro.build.type":
                return "user";
            case "ro.build.tags":
                return "release-keys";
            case "ro.build.selinux":
                return "1";
            case "ro.boot.verifiedbootstate":
                return "green";
            case "ro.boot.flash.locked":
                return "1";
            case "ro.boot.veritymode":
                return "enforcing";
            case "ro.boot.warranty_bit":
            case "ro.warranty_bit":
                return "0";
            case "ro.kernel.qemu":
                return "0";
            case "sys.oem_unlock_allowed":
                return "0";
            case "service.adb.root":
                return "0";
            case "init.svc.adbd":
                return "stopped";
            default:
                return null;
        }
    }

    private static void hookDebugger() {
        try {
            XposedHelpers.findAndHookMethod(Debug.class, "isDebuggerConnected", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    param.setResult(Boolean.FALSE);
                }
            });
            XposedHelpers.findAndHookMethod(Debug.class, "waitingForDebugger", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    param.setResult(Boolean.FALSE);
                }
            });
        } catch (Throwable t) {
            log("hookDebugger: " + t);
        }
    }

    private static void hookFileChecks() {
        try {
            XposedHelpers.findAndHookMethod(File.class, "exists", new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    if (!Boolean.TRUE.equals(param.getResult())) {
                        return;
                    }
                    File f = (File) param.thisObject;
                    String path = f.getAbsolutePath().toLowerCase(Locale.US);
                    if (isSuspiciousPath(path)) {
                        param.setResult(Boolean.FALSE);
                    }
                }
            });
        } catch (Throwable t) {
            log("hookFileChecks: " + t);
        }
    }

    private static boolean isSuspiciousPath(String path) {
        if (path.equals("/su") || path.endsWith("/su") || path.endsWith("/su/")
                || path.endsWith("/sbin/su") || path.endsWith("/xbin/su")) {
            return true;
        }
        return path.contains("magisk")
                || path.contains("supersu")
                || path.contains("superuser")
                || path.contains("frida")
                || path.contains("xposed")
                || path.contains("lsposed")
                || path.contains("edxposed")
                || path.contains("riru")
                || path.contains("zygisk")
                || path.contains("kernelsu")
                || path.contains("/ksu");
    }

    // ---------------------------------------------------- classloader hiding

    /** DeviceUtils.isXposedExists() probes these class names; hide them from the app. */
    private static void hookClassLoader() {
        try {
            XposedHelpers.findAndHookMethod(ClassLoader.class, "loadClass", String.class, boolean.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) throws Throwable {
                            Object arg = param.args[0];
                            if (!(arg instanceof String)) {
                                return;
                            }
                            String name = (String) arg;
                            if (name.startsWith("de.robv.android.xposed.")
                                    || name.startsWith("org.lsposed.")
                                    || name.startsWith("io.github.libxposed.")) {
                                param.setThrowable(new ClassNotFoundException(name));
                            }
                        }
                    });
        } catch (Throwable t) {
            log("hookClassLoader: " + t);
        }
    }

    // ------------------------------------------------------- package visibility
    private static void hookPackageManager(ClassLoader cl) {
        try {
            Class<?> apm = XposedHelpers.findClass("android.app.ApplicationPackageManager", cl);
            for (final Method m : apm.getDeclaredMethods()) {
                String name = m.getName();
                if ("getPackageInfo".equals(name) || "getApplicationInfo".equals(name)) {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            if (param.args == null || param.args.length == 0
                                    || !(param.args[0] instanceof String)) {
                                return;
                            }
                            String pkg = (String) param.args[0];
                            if (RISK_PACKAGES.contains(pkg)) {
                                param.setThrowable(new PackageManager.NameNotFoundException(pkg));
                            }
                        }
                    });
                } else if ("getInstalledPackages".equals(name)
                        || "getInstalledApplications".equals(name)) {
                    XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            Object result = param.getResult();
                            if (!(result instanceof List)) {
                                return;
                            }
                            List<?> in = (List<?>) result;
                            ArrayList<Object> out = new ArrayList<Object>(in.size());
                            for (Object item : in) {
                                String pkg = packageNameOf(item);
                                if (pkg == null || !RISK_PACKAGES.contains(pkg)) {
                                    out.add(item);
                                }
                            }
                            if (out.size() != in.size()) {
                                param.setResult(out);
                            }
                        }
                    });
                }
            }
        } catch (Throwable t) {
            log("hookPackageManager: " + t);
        }
    }

    private static String packageNameOf(Object item) {
        try {
            Object pkg = XposedHelpers.getObjectField(item, "packageName");
            return pkg instanceof String ? (String) pkg : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    // ------------------------------------------------------------------- toasts

    private static void hookToasts(ClassLoader cl) {
        try {
            Class<?> toast = XposedHelpers.findClassIfExists("com.shopee.bke.lib.commonui.toast.a", cl);
            if (toast == null) {
                log("hookToasts: class not found");
                return;
            }
            XposedBridge.hookAllConstructors(toast, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    if (param.args == null) {
                        return;
                    }
                    for (Object arg : param.args) {
                        if (arg instanceof CharSequence) {
                            log("toast: " + arg);
                            return;
                        }
                    }
                }
            });
        } catch (Throwable t) {
            log("hookToasts: " + t);
        }
    }

    // --------------------------------------------------------------- kill guard

    private static void hookKillGuard(ClassLoader cl) {
        XC_MethodHook guard = new XC_MethodHook() {
            @Override
            protected void beforeHookedMethod(MethodHookParam param) {
                if (isKillGuarded()) {
                    param.setResult(null);
                }
            }
        };
        try {
            XposedHelpers.findAndHookMethod(System.class, "exit", int.class, guard);
        } catch (Throwable t) {
            log("System.exit: " + t);
        }
        try {
            XposedHelpers.findAndHookMethod(Runtime.class, "exit", int.class, guard);
        } catch (Throwable t) {
            log("Runtime.exit: " + t);
        }
        try {
            XposedHelpers.findAndHookMethod(Runtime.class, "halt", int.class, guard);
        } catch (Throwable t) {
            log("Runtime.halt: " + t);
        }
        try {
            XposedHelpers.findAndHookMethod(Process.class, "killProcess", int.class,
                    new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            if (isKillGuarded()
                                    && ((Integer) param.args[0]) == Process.myPid()) {
                                param.setResult(null);
                            }
                        }
                    });
        } catch (Throwable t) {
            log("Process.killProcess: " + t);
        }
        try {
            Class<?> activity = XposedHelpers.findClass("android.app.Activity", cl);
            hookAll(activity, "finishAffinity", new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    if (isKillGuarded()) {
                        param.setResult(null);
                    }
                }
            });
        } catch (Throwable t) {
            log("finishAffinity: " + t);
        }
    }

    private static void armKillGuard() {
        boolean wasArmed = isKillGuarded();
        sKillGuardUntil = SystemClock.elapsedRealtime() + KILL_GUARD_MS;
        if (!wasArmed) {
            log("kill guard armed");
        }
    }

    private static boolean isKillGuarded() {
        return SystemClock.elapsedRealtime() < sKillGuardUntil;
    }

    // -------------------------------------------------------------------- utils

    private static void hookAll(Class<?> clazz, String methodName, XC_MethodHook hook) {
        try {
            XposedBridge.hookAllMethods(clazz, methodName, hook);
        } catch (Throwable t) {
            log("hookAll " + clazz.getName() + "#" + methodName + ": " + t);
        }
    }

    private static void log(String msg) {
        XposedBridge.log(TAG + msg);
    }
}
