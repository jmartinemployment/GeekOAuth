using GeekOAuth.Abstractions.Models;
using GeekOAuth.Application.Services;
using GeekOAuth.IntegrationTests.Helpers;
using GeekOAuth.Pages.Account;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace GeekOAuth.IntegrationTests;

// No Docker needed: the password-and-code check, turning two-factor off, and the phone pages, over users held in memory.
public sealed class AccountSecurityPageTests
{
    private const string Number = "+15550109999";

    private static async Task<(TestAccounts Accounts, ApplicationUser User, string Key, IList<string> RecoveryCodes)> WithTwoFactorAsync()
    {
        var accounts = new TestAccounts();
        var user = await accounts.AddUserAsync();
        await accounts.Users.ResetAuthenticatorKeyAsync(user);
        var key = (await accounts.Users.GetAuthenticatorKeyAsync(user))!;
        await accounts.Users.SetTwoFactorEnabledAsync(user, true);
        await accounts.Create<EmailTwoFactor>().MarkAuthenticatorAppAsync(user);
        var codes = (await accounts.Users.GenerateNewTwoFactorRecoveryCodesAsync(user, 10))!.ToList();
        return (accounts, user, key, codes);
    }

    // ── StrongConfirmation ──────────────────────────────────────────────────

    [Fact]
    public async Task Without_two_factor_the_password_alone_confirms_and_a_wrong_one_counts_toward_lockout()
    {
        var accounts = new TestAccounts();
        var user = await accounts.AddUserAsync();
        var confirmation = accounts.Create<StrongConfirmation>();

        Assert.Equal(StrongConfirmationResult.Rejected, await confirmation.ConfirmAsync(user, "wrong", null));
        Assert.Equal(1, await accounts.Users.GetAccessFailedCountAsync(user));
        Assert.Equal(StrongConfirmationResult.Confirmed, await confirmation.ConfirmAsync(user, TestAccounts.Password, null));
        Assert.Equal(0, await accounts.Users.GetAccessFailedCountAsync(user));
    }

    [Fact]
    public async Task With_two_factor_the_password_needs_a_code()
    {
        var (accounts, user, key, _) = await WithTwoFactorAsync();
        var confirmation = accounts.Create<StrongConfirmation>();

        Assert.Equal(StrongConfirmationResult.Rejected, await confirmation.ConfirmAsync(user, TestAccounts.Password, null));
        Assert.Equal(StrongConfirmationResult.Rejected, await confirmation.ConfirmAsync(user, TestAccounts.Password, "000000"));
        Assert.Equal(StrongConfirmationResult.Confirmed, await confirmation.ConfirmAsync(user, TestAccounts.Password, AuthenticatorCode.Now(key)));
    }

    [Fact]
    public async Task A_wrong_password_never_spends_a_recovery_code_and_a_right_one_spends_it_and_says_so()
    {
        var (accounts, user, _, codes) = await WithTwoFactorAsync();
        var confirmation = accounts.Create<StrongConfirmation>();

        Assert.Equal(StrongConfirmationResult.Rejected, await confirmation.ConfirmAsync(user, "wrong", codes[0]));
        Assert.Equal(10, await accounts.Users.CountRecoveryCodesAsync(user));
        Assert.Empty(accounts.Alerts.Calls);

        Assert.Equal(StrongConfirmationResult.Confirmed, await confirmation.ConfirmAsync(user, TestAccounts.Password, codes[0]));
        Assert.Equal(9, await accounts.Users.CountRecoveryCodesAsync(user));
        Assert.Single(accounts.Alerts.Calls, call => call.EndsWith(", RecoveryCodeUsed)", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_locked_account_is_refused_before_anything_is_checked()
    {
        var accounts = new TestAccounts();
        var user = await accounts.AddUserAsync();
        await accounts.Users.SetLockoutEndDateAsync(user, DateTimeOffset.UtcNow.AddMinutes(5));

        Assert.Equal(StrongConfirmationResult.LockedOut, await accounts.Create<StrongConfirmation>().ConfirmAsync(user, TestAccounts.Password, null));
    }

    // ── Going back from the app to emailed codes ───────────────────────────

    [Fact]
    public async Task The_app_is_removed_only_with_the_password_and_a_code_and_two_factor_stays_on_by_email()
    {
        var (accounts, user, key, _) = await WithTwoFactorAsync();

        var wrong = accounts.Page<DisableAuthenticatorModel>(user);
        wrong.Input = new() { Password = TestAccounts.Password, Code = "000000" };
        Assert.IsType<PageResult>(await wrong.OnPostAsync());
        Assert.True(user.TwoFactorEnabled);

        var right = accounts.Page<DisableAuthenticatorModel>(user);
        right.Input = new() { Password = TestAccounts.Password, Code = AuthenticatorCode.Now(key) };
        Assert.Equal("EnableAuthenticator", Assert.IsType<RedirectToPageResult>(await right.OnPostAsync()).PageName);

        Assert.True(user.TwoFactorEnabled);
        Assert.False(await accounts.Create<EmailTwoFactor>().UsesAuthenticatorAppAsync(user));
        Assert.Null(await accounts.Users.GetAuthenticatorKeyAsync(user));
        Assert.Equal(0, await accounts.Users.CountRecoveryCodesAsync(user));
        Assert.Single(accounts.Alerts.Calls, call => call.EndsWith(", AuthenticatorAppRemoved)", StringComparison.Ordinal));
    }

    // ── Adding and removing a phone number ─────────────────────────────────

    [Fact]
    public async Task Asking_for_a_number_texts_it_and_seals_it_for_this_account()
    {
        var accounts = new TestAccounts();
        var user = await accounts.AddUserAsync();
        var page = accounts.Page<PhoneNumberModel>(user);
        page.Input = new() { Phone = "+1 (555) 010-9999", Password = TestAccounts.Password };

        Assert.Equal("ConfirmPhoneNumber", Assert.IsType<RedirectToPageResult>(await page.OnPostAsync()).PageName);

        Assert.Single(accounts.Verification.Calls, call => call == $"StartAsync({Number})");
        var sealedValue = Assert.IsType<string>(page.TempData[PendingPhone.TempDataKey]);
        Assert.DoesNotContain(Number, sealedValue);
        Assert.Equal(Number, accounts.Create<PendingPhone>().Open(sealedValue, user.Id, await accounts.Users.GetSecurityStampAsync(user)));
        Assert.Null(user.PhoneNumber);
    }

    [Fact]
    public async Task A_wrong_password_texts_nothing()
    {
        var accounts = new TestAccounts();
        var user = await accounts.AddUserAsync();
        var page = accounts.Page<PhoneNumberModel>(user);
        page.Input = new() { Phone = Number, Password = "wrong" };

        Assert.IsType<PageResult>(await page.OnPostAsync());

        Assert.Equal("Invalid password.", page.ErrorMessage);
        Assert.DoesNotContain(accounts.Verification.Calls, call => call.StartsWith("StartAsync", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Once_the_cap_is_reached_no_recovery_code_is_spent_and_nothing_is_texted()
    {
        var (accounts, user, _, codes) = await WithTwoFactorAsync();
        // The page uses the helper's one throttle; this account's hour is filled on it.
        var throttle = accounts.Resolve<PhoneVerificationThrottle>();
        for (var i = 0; i < PhoneVerificationThrottle.MaxPerHour; i++)
            Assert.True(throttle.TryAcquire(user.Id, null, out _));

        var page = accounts.Page<PhoneNumberModel>(user);
        page.Input = new() { Phone = Number, Password = TestAccounts.Password, Code = codes[0] };

        Assert.IsType<PageResult>(await page.OnPostAsync());

        Assert.StartsWith("Too many codes requested.", page.ErrorMessage);
        Assert.Equal(10, await accounts.Users.CountRecoveryCodesAsync(user));
        Assert.DoesNotContain(accounts.Verification.Calls, call => call.StartsWith("StartAsync", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Removing_the_number_takes_the_password_and_tells_the_old_number()
    {
        var accounts = new TestAccounts();
        var user = await accounts.AddUserAsync();
        user.PhoneNumber = Number;
        user.PhoneNumberConfirmed = true;

        var wrong = accounts.Page<RemovePhoneNumberModel>(user);
        wrong.Input = new() { Password = "wrong" };
        Assert.IsType<PageResult>(await wrong.OnPostAsync());
        Assert.Equal(Number, user.PhoneNumber);

        var right = accounts.Page<RemovePhoneNumberModel>(user);
        right.Input = new() { Password = TestAccounts.Password };
        Assert.Equal("PhoneNumber", Assert.IsType<RedirectToPageResult>(await right.OnPostAsync()).PageName);

        Assert.Null(user.PhoneNumber);
        Assert.False(user.PhoneNumberConfirmed);
        Assert.Single(accounts.Alerts.Calls, call => call.StartsWith($"NotifyPhoneAsync({Number}, PhoneNumberChanged", StringComparison.Ordinal));
    }
}
