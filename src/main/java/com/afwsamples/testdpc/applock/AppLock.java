/*
 * Copyright (C) 2026 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.afwsamples.testdpc.applock;

import android.app.Activity;
import android.app.Application;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.Bundle;
import android.os.SystemClock;
import android.util.Base64;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * App-level password lock ("self protection") for TestDPC.
 *
 * <p>The password is never stored; only a salted PBKDF2 hash is kept in private shared
 * preferences. The unlocked state lives in memory only, so killing the process re-locks the app.
 * The app also re-locks once all of its activities have been in the background for longer than
 * {@link #RELOCK_GRACE_MS}.
 */
public final class AppLock {

  public static final int MIN_PASSWORD_LENGTH = 4;

  /** How long the app may stay in the background before it asks for the password again. */
  private static final long RELOCK_GRACE_MS = 30_000L;

  /** Failed attempts allowed before throttling kicks in. */
  private static final int FREE_ATTEMPTS = 5;

  private static final long BASE_LOCKOUT_MS = 30_000L;
  private static final long MAX_LOCKOUT_MS = 30 * 60_000L;

  private static final String PREFS = "app_lock";
  private static final String KEY_HASH = "hash";
  private static final String KEY_SALT = "salt";
  private static final String KEY_FAILED = "failed_attempts";
  private static final String KEY_LOCKOUT_UNTIL_WALL = "lockout_until";

  // PBKDF2WithHmacSHA1 is available on all supported API levels (minSdk 21).
  private static final String KDF = "PBKDF2WithHmacSHA1";
  private static final int ITERATIONS = 20_000;
  private static final int KEY_BITS = 256;
  private static final int SALT_BYTES = 16;

  private static boolean sUnlocked;
  private static long sBackgroundedAt; // elapsedRealtime, 0 when in foreground
  private static int sStartedActivities;
  private static boolean sCallbacksRegistered;

  private AppLock() {}

  /** Registers lifecycle tracking. Safe to call multiple times; call from the main thread. */
  public static void init(Context context) {
    if (sCallbacksRegistered) {
      return;
    }
    sCallbacksRegistered = true;
    Application app = (Application) context.getApplicationContext();
    app.registerActivityLifecycleCallbacks(
        new Application.ActivityLifecycleCallbacks() {
          @Override
          public void onActivityStarted(Activity activity) {
            sStartedActivities++;
          }

          @Override
          public void onActivityStopped(Activity activity) {
            sStartedActivities = Math.max(0, sStartedActivities - 1);
            if (sStartedActivities == 0 && !activity.isChangingConfigurations()) {
              sBackgroundedAt = SystemClock.elapsedRealtime();
            }
          }

          @Override
          public void onActivityCreated(Activity activity, Bundle savedInstanceState) {}

          @Override
          public void onActivityResumed(Activity activity) {}

          @Override
          public void onActivityPaused(Activity activity) {}

          @Override
          public void onActivitySaveInstanceState(Activity activity, Bundle outState) {}

          @Override
          public void onActivityDestroyed(Activity activity) {}
        });
  }

  /** Returns whether a password has been configured. */
  public static boolean hasPassword(Context context) {
    return prefs(context).contains(KEY_HASH);
  }

  /** Returns true if protected UI may be shown right now. */
  public static boolean isUnlocked() {
    if (!sUnlocked) {
      return false;
    }
    if (sBackgroundedAt != 0
        && SystemClock.elapsedRealtime() - sBackgroundedAt > RELOCK_GRACE_MS) {
      lock();
      return false;
    }
    sBackgroundedAt = 0;
    return true;
  }

  public static void lock() {
    sUnlocked = false;
    sBackgroundedAt = 0;
  }

  static void markUnlocked() {
    sUnlocked = true;
    sBackgroundedAt = 0;
  }

  /** Stores a new password (replacing any existing one). */
  static void setPassword(Context context, String password) {
    byte[] salt = new byte[SALT_BYTES];
    new SecureRandom().nextBytes(salt);
    byte[] hash = derive(password, salt);
    prefs(context)
        .edit()
        .putString(KEY_SALT, Base64.encodeToString(salt, Base64.NO_WRAP))
        .putString(KEY_HASH, Base64.encodeToString(hash, Base64.NO_WRAP))
        .remove(KEY_FAILED)
        .remove(KEY_LOCKOUT_UNTIL_WALL)
        .commit();
  }

  /**
   * Checks the password, applying brute-force throttling. Callers must check {@link
   * #getRemainingLockoutMs} first; this returns false while locked out.
   */
  static boolean verify(Context context, String password) {
    if (getRemainingLockoutMs(context) > 0) {
      return false;
    }
    SharedPreferences prefs = prefs(context);
    String saltB64 = prefs.getString(KEY_SALT, null);
    String hashB64 = prefs.getString(KEY_HASH, null);
    if (saltB64 == null || hashB64 == null) {
      return false;
    }
    byte[] expected = Base64.decode(hashB64, Base64.NO_WRAP);
    byte[] actual = derive(password, Base64.decode(saltB64, Base64.NO_WRAP));
    if (MessageDigest.isEqual(expected, actual)) {
      prefs.edit().remove(KEY_FAILED).remove(KEY_LOCKOUT_UNTIL_WALL).commit();
      return true;
    }
    int failed = prefs.getInt(KEY_FAILED, 0) + 1;
    SharedPreferences.Editor editor = prefs.edit().putInt(KEY_FAILED, failed);
    if (failed >= FREE_ATTEMPTS) {
      // 30s, 60s, 120s ... capped at 30 minutes.
      int exponent = Math.min(failed - FREE_ATTEMPTS, 10);
      long lockout = Math.min(BASE_LOCKOUT_MS << exponent, MAX_LOCKOUT_MS);
      editor.putLong(KEY_LOCKOUT_UNTIL_WALL, System.currentTimeMillis() + lockout);
    }
    editor.commit();
    return false;
  }

  /** Milliseconds until another attempt is allowed, or 0. */
  static long getRemainingLockoutMs(Context context) {
    long until = prefs(context).getLong(KEY_LOCKOUT_UNTIL_WALL, 0);
    long remaining = until - System.currentTimeMillis();
    if (remaining > MAX_LOCKOUT_MS) {
      // Clock was moved backwards; don't lock the owner out forever.
      remaining = MAX_LOCKOUT_MS;
      prefs(context)
          .edit()
          .putLong(KEY_LOCKOUT_UNTIL_WALL, System.currentTimeMillis() + remaining)
          .commit();
    }
    return Math.max(0, remaining);
  }

  private static byte[] derive(String password, byte[] salt) {
    try {
      KeySpec spec = new PBEKeySpec(password.toCharArray(), salt, ITERATIONS, KEY_BITS);
      return SecretKeyFactory.getInstance(KDF).generateSecret(spec).getEncoded();
    } catch (Exception e) {
      throw new IllegalStateException("Unable to hash app lock password", e);
    }
  }

  private static SharedPreferences prefs(Context context) {
    return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
  }
}
