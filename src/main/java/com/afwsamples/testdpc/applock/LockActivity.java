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
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.TextView;
import com.afwsamples.testdpc.R;

/**
 * Password screen for the app lock. Handles three modes:
 *
 * <ul>
 *   <li>{@link #MODE_SETUP}: no password yet; create and confirm one.
 *   <li>{@link #MODE_UNLOCK}: enter the password to unlock.
 *   <li>{@link #MODE_CHANGE}: enter the current password, then a new one.
 * </ul>
 *
 * Returns {@link #RESULT_OK} on success and {@link #RESULT_CANCELED} if the user backs out.
 */
public class LockActivity extends Activity {

  private static final String EXTRA_MODE = "mode";
  static final int MODE_SETUP = 0;
  static final int MODE_UNLOCK = 1;
  static final int MODE_CHANGE = 2;

  private final Handler mHandler = new Handler(Looper.getMainLooper());

  private int mMode;
  private EditText mCurrent;
  private EditText mNew;
  private EditText mConfirm;
  private TextView mError;
  private Button mSubmit;
  private boolean mBusy;

  /** Intent that either sets up a password (first run) or asks for it. */
  public static Intent createUnlockIntent(Context context) {
    return new Intent(context, LockActivity.class)
        .putExtra(EXTRA_MODE, AppLock.hasPassword(context) ? MODE_UNLOCK : MODE_SETUP);
  }

  /** Intent for changing the existing password. */
  public static Intent createChangePasswordIntent(Context context) {
    return new Intent(context, LockActivity.class)
        .putExtra(EXTRA_MODE, AppLock.hasPassword(context) ? MODE_CHANGE : MODE_SETUP);
  }

  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    // Keep the password screen out of screenshots and the recents thumbnail.
    getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
    setContentView(R.layout.app_lock_activity);

    mMode = getIntent().getIntExtra(EXTRA_MODE, MODE_UNLOCK);
    TextView title = findViewById(R.id.app_lock_title);
    TextView message = findViewById(R.id.app_lock_message);
    mCurrent = findViewById(R.id.app_lock_current);
    mNew = findViewById(R.id.app_lock_new);
    mConfirm = findViewById(R.id.app_lock_confirm);
    mError = findViewById(R.id.app_lock_error);
    mSubmit = findViewById(R.id.app_lock_submit);

    switch (mMode) {
      case MODE_SETUP:
        title.setText(R.string.app_lock_setup_title);
        message.setText(R.string.app_lock_setup_message);
        mCurrent.setVisibility(View.GONE);
        mSubmit.setText(R.string.app_lock_save);
        break;
      case MODE_CHANGE:
        title.setText(R.string.app_lock_change_title);
        message.setVisibility(View.GONE);
        mSubmit.setText(R.string.app_lock_save);
        break;
      case MODE_UNLOCK:
      default:
        title.setText(R.string.app_lock_unlock_title);
        message.setText(R.string.app_lock_unlock_message);
        mNew.setVisibility(View.GONE);
        mConfirm.setVisibility(View.GONE);
        mSubmit.setText(R.string.app_lock_unlock);
        break;
    }

    mSubmit.setOnClickListener(v -> submit());
    EditText last = mMode == MODE_UNLOCK ? mCurrent : mConfirm;
    last.setImeOptions(EditorInfo.IME_ACTION_DONE);
    last.setOnEditorActionListener(
        (v, actionId, event) -> {
          if (actionId == EditorInfo.IME_ACTION_DONE) {
            submit();
            return true;
          }
          return false;
        });
  }

  @Override
  protected void onResume() {
    super.onResume();
    updateLockout();
  }

  @Override
  protected void onDestroy() {
    mHandler.removeCallbacksAndMessages(null);
    super.onDestroy();
  }

  private void submit() {
    if (mBusy || AppLock.getRemainingLockoutMs(this) > 0) {
      return;
    }
    mError.setText(null);
    final String current = mCurrent.getText().toString();
    final String newPassword = mNew.getText().toString();

    if (mMode != MODE_UNLOCK) {
      if (newPassword.length() < AppLock.MIN_PASSWORD_LENGTH) {
        mError.setText(getString(R.string.app_lock_too_short, AppLock.MIN_PASSWORD_LENGTH));
        return;
      }
      if (!newPassword.equals(mConfirm.getText().toString())) {
        mError.setText(R.string.app_lock_mismatch);
        return;
      }
    }

    // Hashing is deliberately slow; keep it off the main thread.
    setBusy(true);
    final Context appContext = getApplicationContext();
    new Thread(
            () -> {
              boolean ok;
              if (mMode == MODE_SETUP) {
                AppLock.setPassword(appContext, newPassword);
                ok = true;
              } else {
                ok = AppLock.verify(appContext, current);
                if (ok && mMode == MODE_CHANGE) {
                  AppLock.setPassword(appContext, newPassword);
                }
              }
              final boolean success = ok;
              mHandler.post(() -> onResult(success));
            },
            "AppLockHash")
        .start();
  }

  private void onResult(boolean success) {
    setBusy(false);
    if (success) {
      AppLock.markUnlocked();
      setResult(RESULT_OK);
      finish();
      return;
    }
    mCurrent.setText(null);
    mError.setText(R.string.app_lock_wrong);
    updateLockout();
  }

  private void updateLockout() {
    long remaining = AppLock.getRemainingLockoutMs(this);
    if (remaining <= 0) {
      setBusy(mBusy);
      return;
    }
    mSubmit.setEnabled(false);
    mCurrent.setEnabled(false);
    mError.setText(getString(R.string.app_lock_locked_out, (remaining + 999) / 1000));
    mHandler.removeCallbacksAndMessages(null);
    mHandler.postDelayed(
        () -> {
          if (AppLock.getRemainingLockoutMs(this) <= 0) {
            mError.setText(null);
          }
          updateLockout();
        },
        1000);
  }

  private void setBusy(boolean busy) {
    mBusy = busy;
    mSubmit.setEnabled(!busy);
    mCurrent.setEnabled(!busy);
    mNew.setEnabled(!busy);
    mConfirm.setEnabled(!busy);
  }
}
