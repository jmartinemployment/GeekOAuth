†
b/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Abstractions/Services/IUserAccountService.cs
	namespace 	
	GeekOAuth
 
. 
Abstractions  
.  !
Services! )
;) *
public 
	interface 
IUserAccountService $
{ 
Task 
< 	"
AccountOperationResult	 
>  
RegisterAsync! .
(. /
string/ 5
email6 ;
,; <
string= C
passwordD L
,L M
CancellationTokenN _
cancellationToken` q
=r s
defaultt {
){ |
;| }
Task 
< 	"
AccountOperationResult	 
>  
ConfirmEmailAsync! 2
(2 3
string3 9
userId: @
,@ A
stringB H
codeI M
,M N
CancellationTokenO `
cancellationTokena r
=s t
defaultu |
)| }
;} ~
Task 
< 	"
AccountOperationResult	 
>  %
RequestPasswordResetAsync! :
(: ;
string; A
emailB G
,G H
CancellationTokenI Z
cancellationToken[ l
=m n
defaulto v
)v w
;w x
Task 
< 	"
AccountOperationResult	 
>  
ResetPasswordAsync! 3
(3 4
string4 :
email; @
,@ A
stringB H
codeI M
,M N
stringO U
newPasswordV a
,a b
CancellationTokenc t
cancellationToken	u Ü
=
á à
default
â ê
)
ê ë
;
ë í
}		 
public 
sealed 
record "
AccountOperationResult +
(+ ,
bool, 0
	Succeeded1 :
,: ;
string< B
?B C
ErrorD I
=J K
nullL P
,P Q
stringR X
?X Y
UserIdZ `
=a b
nullc g
)g h
;h i‹
i/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Abstractions/Security/IUserAuthenticationService.cs
	namespace 	
	GeekOAuth
 
. 
Abstractions  
.  !
Security! )
;) *
public 
	interface &
IUserAuthenticationService +
{ 
Task 
< 	'
AuthenticationAttemptResult	 $
>$ %
SignInAsync& 1
(1 2
string 
email 
, 
string 
password 
, 
bool 

rememberMe 
, 
CancellationToken 
cancellationToken +
=, -
default. 5
)5 6
;6 7
} 
public 
sealed 
record '
AuthenticationAttemptResult 0
(0 1
SignInResult 
Result 
, 
ApplicationUser 
? 
User 
, 
bool &
PerformedDummyVerification	 #
)# $
;$ %í
[/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Abstractions/Services/IAuditLogger.cs
	namespace 	
	GeekOAuth
 
. 
Abstractions  
.  !
Services! )
;) *
public 
	interface 
IAuditLogger 
{ 
void 
LoginSuccess	 
( 
string 
userId #
,# $
string% +
ip, .
,. /
string0 6
?6 7
clientId8 @
)@ A
;A B
void 
LoginFailure	 
( 
string 
email "
," #
string$ *
ip+ -
,- .
string/ 5
reason6 <
,< =
int> A
lockoutCountB N
)N O
;O P
void 
TwoFactorSuccess	 
( 
string  
userId! '
,' (
string) /
ip0 2
)2 3
;3 4
void 
TwoFactorFailure	 
( 
string  
userId! '
,' (
string) /
ip0 2
)2 3
;3 4
void		 
TokenIssued			 
(		 
string		 
	grantType		 %
,		% &
string		' -
clientId		. 6
,		6 7
string		8 >
?		> ?
userId		@ F
,		F G
IEnumerable		H S
<		S T
string		T Z
>		Z [
scopes		\ b
)		b c
;		c d
void

 
TokenRevoked

	 
(

 
string

 
token

 "
,

" #
string

$ *
?

* +
clientId

, 4
)

4 5
;

5 6
void 
ClientRegistered	 
( 
string  
clientId! )
)) *
;* +
} ¬
`/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Abstractions/Services/IAuthEmailService.cs
	namespace 	
	GeekOAuth
 
. 
Abstractions  
.  !
Services! )
;) *
public 
	interface 
IAuthEmailService "
{ 
Task &
SendEmailConfirmationAsync	 #
(# $
string$ *
email+ 0
,0 1
string2 8
confirmationLink9 I
,I J
CancellationTokenK \
cancellationToken] n
=o p
defaultq x
)x y
;y z
Task "
SendPasswordResetAsync	 
(  
string  &
email' ,
,, -
string. 4
	resetLink5 >
,> ?
CancellationToken@ Q
cancellationTokenR c
=d e
defaultf m
)m n
;n o
} ÄC
b/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Abstractions/Repositories/IUserRepository.cs
	namespace 	
	GeekOAuth
 
. 
Abstractions  
.  !
Repositories! -
;- .
public 
	interface 
IUserRepository  
{ 
Task 
< 	
ApplicationUser	 
? 
> 
FindByIdAsync (
(( )
string) /
userId0 6
)6 7
;7 8
Task		 
<		 	
ApplicationUser			 
?		 
>		 
FindByNameAsync		 *
(		* +
string		+ 1
normalizedUserName		2 D
)		D E
;		E F
Task

 
<

 	
ApplicationUser

	 
?

 
>

 
FindByEmailAsync

 +
(

+ ,
string

, 2
normalizedEmail

3 B
)

B C
;

C D
Task 
CreateAsync	 
( 
ApplicationUser $
user% )
)) *
;* +
Task 
UpdateAsync	 
( 
ApplicationUser $
user% )
)) *
;* +
Task 
DeleteAsync	 
( 
string 
userId "
)" #
;# $
Task 
< 	
string	 
? 
>  
GetPasswordHashAsync &
(& '
string' -
userId. 4
)4 5
;5 6
Task  
SetPasswordHashAsync	 
( 
string $
userId% +
,+ ,
string- 3
?3 4
passwordHash5 A
)A B
;B C
Task 
< 	
string	 
? 
> !
GetSecurityStampAsync '
(' (
string( .
userId/ 5
)5 6
;6 7
Task !
SetSecurityStampAsync	 
( 
string %
userId& ,
,, -
string. 4
stamp5 :
): ;
;; <
Task 
< 	
bool	 
> "
GetEmailConfirmedAsync %
(% &
string& ,
userId- 3
)3 4
;4 5
Task "
SetEmailConfirmedAsync	 
(  
string  &
userId' -
,- .
bool/ 3
	confirmed4 =
)= >
;> ?
Task 
< 	
DateTimeOffset	 
? 
> 
GetLockoutEndAsync ,
(, -
string- 3
userId4 :
): ;
;; <
Task 
SetLockoutEndAsync	 
( 
string "
userId# )
,) *
DateTimeOffset+ 9
?9 :

lockoutEnd; E
)E F
;F G
Task 
< 	
int	 
> %
GetAccessFailedCountAsync '
(' (
string( .
userId/ 5
)5 6
;6 7
Task 
< 	
int	 
> +
IncrementAccessFailedCountAsync -
(- .
string. 4
userId5 ;
); <
;< =
Task '
ResetAccessFailedCountAsync	 $
($ %
string% +
userId, 2
)2 3
;3 4
Task 
< 	
bool	 
> "
GetLockoutEnabledAsync %
(% &
string& ,
userId- 3
)3 4
;4 5
Task "
SetLockoutEnabledAsync	 
(  
string  &
userId' -
,- .
bool/ 3
enabled4 ;
); <
;< =
Task   
<   	
bool  	 
>   $
GetTwoFactorEnabledAsync   '
(  ' (
string  ( .
userId  / 5
)  5 6
;  6 7
Task!! $
SetTwoFactorEnabledAsync!!	 !
(!!! "
string!!" (
userId!!) /
,!!/ 0
bool!!1 5
enabled!!6 =
)!!= >
;!!> ?
Task## 
<## 	
string##	 
?## 
>## $
GetAuthenticatorKeyAsync## *
(##* +
string##+ 1
userId##2 8
)##8 9
;##9 :
Task$$ $
SetAuthenticatorKeyAsync$$	 !
($$! "
string$$" (
userId$$) /
,$$/ 0
string$$1 7
?$$7 8
key$$9 <
)$$< =
;$$= >
Task&& 
<&& 	
IList&&	 
<&& 
string&& 
>&& 
>&& 
GetRolesAsync&& %
(&&% &
string&&& ,
userId&&- 3
)&&3 4
;&&4 5
Task'' 
AddToRoleAsync''	 
('' 
string'' 
userId'' %
,''% &
string''' -
normalizedRoleName''. @
)''@ A
;''A B
Task(( 
RemoveFromRoleAsync((	 
((( 
string(( #
userId(($ *
,((* +
string((, 2
normalizedRoleName((3 E
)((E F
;((F G
Task)) 
<)) 	
bool))	 
>)) 
IsInRoleAsync)) 
()) 
string)) #
userId))$ *
,))* +
string)), 2
normalizedRoleName))3 E
)))E F
;))F G
Task** 
<** 	
IList**	 
<** 
ApplicationUser** 
>** 
>**  
GetUsersInRoleAsync**! 4
(**4 5
string**5 ;
normalizedRoleName**< N
)**N O
;**O P
Task,, 
<,, 	
IList,,	 
<,, 
Claim,, 
>,, 
>,, 
GetClaimsAsync,, %
(,,% &
string,,& ,
userId,,- 3
),,3 4
;,,4 5
Task-- 
AddClaimsAsync--	 
(-- 
string-- 
userId-- %
,--% &
IEnumerable--' 2
<--2 3
Claim--3 8
>--8 9
claims--: @
)--@ A
;--A B
Task.. 
RemoveClaimsAsync..	 
(.. 
string.. !
userId.." (
,..( )
IEnumerable..* 5
<..5 6
Claim..6 ;
>..; <
claims..= C
)..C D
;..D E
Task// 
ReplaceClaimAsync//	 
(// 
string// !
userId//" (
,//( )
Claim//* /
claim//0 5
,//5 6
Claim//7 <
newClaim//= E
)//E F
;//F G
Task11 
<11 	
IEnumerable11	 
<11 
string11 
>11 
>11 !
GetRecoveryCodesAsync11 3
(113 4
string114 :
userId11; A
)11A B
;11B C
Task22 %
ReplaceRecoveryCodesAsync22	 "
(22" #
string22# )
userId22* 0
,220 1
IEnumerable222 =
<22= >
string22> D
>22D E
codes22F K
)22K L
;22L M
Task33 
<33 	
bool33	 
>33 #
RedeemRecoveryCodeAsync33 &
(33& '
string33' -
userId33. 4
,334 5
string336 <
code33= A
)33A B
;33B C
Task44 
<44 	
int44	 
>44 #
CountRecoveryCodesAsync44 %
(44% &
string44& ,
userId44- 3
)443 4
;444 5
Task66 
<66 	
string66	 
?66 
>66 
GetTokenAsync66 
(66  
string66  &
userId66' -
,66- .
string66/ 5
loginProvider666 C
,66C D
string66E K
name66L P
)66P Q
;66Q R
Task77 
SetTokenAsync77	 
(77 
string77 
userId77 $
,77$ %
string77& ,
loginProvider77- :
,77: ;
string77< B
name77C G
,77G H
string77I O
?77O P
value77Q V
)77V W
;77W X
Task88 
RemoveTokenAsync88	 
(88 
string88  
userId88! '
,88' (
string88) /
loginProvider880 =
,88= >
string88? E
name88F J
)88J K
;88K L
}99 ±
_/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Abstractions/Data/IDbConnectionFactory.cs
	namespace 	
	GeekOAuth
 
. 
Abstractions  
.  !
Data! %
;% &
public 
	interface  
IDbConnectionFactory %
{ 
IDbConnection 
CreateConnection "
(" #
)# $
;$ %
} ¡
\/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Abstractions/Models/ApplicationUser.cs
	namespace 	
	GeekOAuth
 
. 
Abstractions  
.  !
Models! '
;' (
public 
class 
ApplicationUser 
: 
IdentityUser +
{ 
public 

string 
? 
DisplayName 
{  
get! $
;$ %
set& )
;) *
}+ ,
public 

string 
? 
Tenant 
{ 
get 
;  
set! $
;$ %
}& '
}		 