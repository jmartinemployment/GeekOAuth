using GeekOAuth.IntegrationTests.Helpers;
using GeekOAuth.Pages.Account;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace GeekOAuth.IntegrationTests;

// No Docker needed: users are held in memory and Twilio Verify is a recorder.
public sealed class PendingPhoneTests
{
    private const string Number = "+15550109999";

    [Fact]
    public async Task A_number_opens_for_the_account_it_was_sealed_for()
    {
        var accounts = new TestAccounts();
        var user = await accounts.AddUserAsync();
        var stamp = await accounts.Users.GetSecurityStampAsync(user);
        var pending = accounts.Create<PendingPhone>();

        Assert.Equal(Number, pending.Open(pending.Seal(user.Id, stamp, Number), user.Id, stamp));
    }

    [Fact]
    public async Task A_number_does_not_open_for_another_account_a_changed_account_or_after_ten_minutes()
    {
        var accounts = new TestAccounts();
        var user = await accounts.AddUserAsync();
        var other = await accounts.AddUserAsync("other@test.local");
        var stamp = await accounts.Users.GetSecurityStampAsync(user);
        var pending = accounts.Create<PendingPhone>();
        var sealedValue = pending.Seal(user.Id, stamp, Number);

        Assert.Null(pending.Open(sealedValue, other.Id, await accounts.Users.GetSecurityStampAsync(other)));
        Assert.Null(pending.Open(sealedValue, user.Id, "another-stamp"));
        Assert.Null(pending.Open(sealedValue[..^4] + "AAAA", user.Id, stamp));
        Assert.Null(pending.Open(Number, user.Id, stamp));
        Assert.Null(pending.Open(null, user.Id, stamp));

        accounts.Clock.Advance(PendingPhone.Lifetime);
        Assert.Null(pending.Open(sealedValue, user.Id, stamp));
    }

    [Fact]
    public async Task A_number_sealed_for_another_account_is_not_confirmed_on_this_one()
    {
        var accounts = new TestAccounts();
        var attacker = await accounts.AddUserAsync("attacker@test.local");
        var victim = await accounts.AddUserAsync("victim@test.local");
        var sealedForAttacker = accounts.Create<PendingPhone>()
            .Seal(attacker.Id, await accounts.Users.GetSecurityStampAsync(attacker), Number);
        accounts.Verification.Answering("CheckAsync", Task.FromResult(true));

        var page = accounts.Page<ConfirmPhoneNumberModel>(victim);
        page.TempData[PendingPhone.TempDataKey] = sealedForAttacker;
        page.Input = new() { Code = "123456" };

        Assert.Equal("PhoneNumber", Assert.IsType<RedirectToPageResult>(await page.OnPostAsync()).PageName);
        Assert.Null(victim.PhoneNumber);
        Assert.False(victim.PhoneNumberConfirmed);
        Assert.DoesNotContain(accounts.Verification.Calls, call => call.StartsWith("CheckAsync", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_accounts_own_number_is_confirmed_with_the_right_code_and_then_forgotten()
    {
        var accounts = new TestAccounts();
        var user = await accounts.AddUserAsync();
        var sealedValue = accounts.Create<PendingPhone>().Seal(user.Id, await accounts.Users.GetSecurityStampAsync(user), Number);
        accounts.Verification.Answering("CheckAsync", Task.FromResult(true));

        var page = accounts.Page<ConfirmPhoneNumberModel>(user);
        page.TempData[PendingPhone.TempDataKey] = sealedValue;
        page.Input = new() { Code = "123456" };

        Assert.Equal("PhoneNumber", Assert.IsType<RedirectToPageResult>(await page.OnPostAsync()).PageName);
        Assert.Equal(Number, user.PhoneNumber);
        Assert.True(user.PhoneNumberConfirmed);
        Assert.False(page.TempData.ContainsKey(PendingPhone.TempDataKey));
    }

    [Fact]
    public async Task A_wrong_code_confirms_nothing_and_keeps_the_number_waiting()
    {
        var accounts = new TestAccounts();
        var user = await accounts.AddUserAsync();
        var sealedValue = accounts.Create<PendingPhone>().Seal(user.Id, await accounts.Users.GetSecurityStampAsync(user), Number);
        accounts.Verification.Answering("CheckAsync", Task.FromResult(false));

        var page = accounts.Page<ConfirmPhoneNumberModel>(user);
        page.TempData[PendingPhone.TempDataKey] = sealedValue;
        page.Input = new() { Code = "000000" };

        Assert.IsType<PageResult>(await page.OnPostAsync());
        Assert.Null(user.PhoneNumber);
        Assert.True(page.TempData.ContainsKey(PendingPhone.TempDataKey));
    }
}
