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

/**
 * Puts an activity behind the app lock. Usage:
 *
 * <pre>
 *   onCreate:         mLockGate = new AppLockGate(this);
 *   onResume:         if (!mLockGate.onResume()) return;
 *   onActivityResult: if (mLockGate.onActivityResult(requestCode, resultCode)) return;
 * </pre>
 *
 * If the user backs out of the password screen, the protected activity is finished.
 */
public final class AppLockGate {

  private static final int REQUEST_UNLOCK = 0x1A0C;

  private final Activity mActivity;
  private boolean mPrompting;

  public AppLockGate(Activity activity) {
    mActivity = activity;
    AppLock.init(activity);
  }

  /** Returns true if the activity is unlocked; otherwise shows the password screen. */
  public boolean onResume() {
    if (AppLock.isUnlocked()) {
      return true;
    }
    if (!mPrompting) {
      mPrompting = true;
      mActivity.startActivityForResult(
          LockActivity.createUnlockIntent(mActivity), REQUEST_UNLOCK);
    }
    return false;
  }

  /** Returns true if the result belonged to the lock screen and was consumed. */
  public boolean onActivityResult(int requestCode, int resultCode) {
    if (requestCode != REQUEST_UNLOCK) {
      return false;
    }
    mPrompting = false;
    if (resultCode != Activity.RESULT_OK) {
      mActivity.finish();
    }
    return true;
  }

  /** Locks the app now and shows the password screen. */
  public void lockNow() {
    AppLock.lock();
    onResume();
  }

  /** Opens the change-password screen. */
  public void changePassword() {
    mActivity.startActivity(LockActivity.createChangePasswordIntent(mActivity));
  }
}
