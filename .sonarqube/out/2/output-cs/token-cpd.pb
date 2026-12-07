ã`
`/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Application/Services/UserAccountService.cs
	namespace		 	
	GeekOAuth		
 
.		 
Application		 
.		  
Services		  (
;		( )
public 
sealed 
class 
UserAccountService &
(& '
UserManager 
< 
ApplicationUser 
>  
userManager! ,
,, -
IAuthEmailService 
emailService "
," #
IConfiguration 
config 
) 
: 
IUserAccountService 0
{ 
public 

async 
Task 
< "
AccountOperationResult ,
>, -
RegisterAsync. ;
(; <
string< B
emailC H
,H I
stringJ P
passwordQ Y
,Y Z
CancellationToken[ l
cancellationTokenm ~
=	 Ä
default
Å à
)
à â
{ 
var 
user 
= 
new 
ApplicationUser &
{ 	
UserName 
= 
email 
, 
Email 
= 
email 
, 
EmailConfirmed 
= 
false "
," #
} 	
;	 

var 
result 
= 
await 
userManager &
.& '
CreateAsync' 2
(2 3
user3 7
,7 8
password9 A
)A B
;B C
if 

( 
! 
result 
. 
	Succeeded 
) 
return 
new "
AccountOperationResult -
(- .
false. 3
,3 4
string5 ;
.; <
Join< @
(@ A
$strA E
,E F
resultG M
.M N
ErrorsN T
.T U
SelectU [
([ \
e\ ]
=>^ `
ea b
.b c
Descriptionc n
)n o
)o p
)p q
;q r
if 

( 
string 
. 
IsNullOrWhiteSpace %
(% &
config& ,
[, -
$str- 8
]8 9
)9 :
): ;
{ 	
var 
confirmToken 
= 
await $
userManager% 0
.0 1/
#GenerateEmailConfirmationTokenAsync1 T
(T U
userU Y
)Y Z
;Z [
await   
userManager   
.   
ConfirmEmailAsync   /
(  / 0
user  0 4
,  4 5
confirmToken  6 B
)  B C
;  C D
Log!! 
.!! 
Information!! 
(!! 
$str!! Y
,!!Y Z
email!![ `
)!!` a
;!!a b
}"" 	
else## 
{$$ 	
var%% 
token%% 
=%% 
await%% 
userManager%% )
.%%) */
#GenerateEmailConfirmationTokenAsync%%* M
(%%M N
user%%N R
)%%R S
;%%S T
var&& 
link&& 
=&& 
	BuildLink&&  
(&&  !
$str&&! 7
,&&7 8
$str&&9 A
,&&A B
user&&C G
.&&G H
Id&&H J
,&&J K
$str&&L R
,&&R S
token&&T Y
)&&Y Z
;&&Z [
await'' 
emailService'' 
.'' &
SendEmailConfirmationAsync'' 9
(''9 :
email'': ?
,''? @
link''A E
,''E F
cancellationToken''G X
)''X Y
;''Y Z
}(( 	
return** 
new** "
AccountOperationResult** )
(**) *
true*** .
,**. /
UserId**0 6
:**6 7
user**8 <
.**< =
Id**= ?
)**? @
;**@ A
}++ 
public-- 

async-- 
Task-- 
<-- "
AccountOperationResult-- ,
>--, -
ConfirmEmailAsync--. ?
(--? @
string--@ F
userId--G M
,--M N
string--O U
encodedCode--V a
,--a b
CancellationToken--c t
cancellationToken	--u Ü
=
--á à
default
--â ê
)
--ê ë
{.. 
var// 
user// 
=// 
await// 
userManager// $
.//$ %
FindByIdAsync//% 2
(//2 3
userId//3 9
)//9 :
;//: ;
if00 

(00 
user00 
is00 
null00 
)00 
return11 
new11 "
AccountOperationResult11 -
(11- .
false11. 3
,113 4
$str115 Q
)11Q R
;11R S
string33 
code33 
;33 
try44 
{55 	
code66 
=66 
Encoding66 
.66 
UTF866  
.66  !
	GetString66! *
(66* +
WebEncoders66+ 6
.666 7
Base64UrlDecode667 F
(66F G
encodedCode66G R
)66R S
)66S T
;66T U
}77 	
catch88 
(88 
FormatException88 
)88 
{99 	
return:: 
new:: "
AccountOperationResult:: -
(::- .
false::. 3
,::3 4
$str::5 Q
)::Q R
;::R S
};; 	
var== 
result== 
=== 
await== 
userManager== &
.==& '
ConfirmEmailAsync==' 8
(==8 9
user==9 =
,=== >
code==? C
)==C D
;==D E
return>> 
result>> 
.>> 
	Succeeded>> 
??? 
new?? "
AccountOperationResult?? (
(??( )
true??) -
,??- .
UserId??/ 5
:??5 6
user??7 ;
.??; <
Id??< >
)??> ?
:@@ 
new@@ "
AccountOperationResult@@ (
(@@( )
false@@) .
,@@. /
$str@@0 W
)@@W X
;@@X Y
}AA 
publicCC 

asyncCC 
TaskCC 
<CC "
AccountOperationResultCC ,
>CC, -%
RequestPasswordResetAsyncCC. G
(CCG H
stringCCH N
emailCCO T
,CCT U
CancellationTokenCCV g
cancellationTokenCCh y
=CCz {
default	CC| É
)
CCÉ Ñ
{DD 
varEE 
userEE 
=EE 
awaitEE 
userManagerEE $
.EE$ %
FindByEmailAsyncEE% 5
(EE5 6
emailEE6 ;
)EE; <
;EE< =
ifFF 

(FF 
userFF 
isFF 
nullFF 
)FF 
returnGG 
newGG "
AccountOperationResultGG -
(GG- .
trueGG. 2
)GG2 3
;GG3 4
varII 
tokenII 
=II 
awaitII 
userManagerII %
.II% &+
GeneratePasswordResetTokenAsyncII& E
(IIE F
userIIF J
)IIJ K
;IIK L
varJJ 
linkJJ 
=JJ 
	BuildLinkJJ 
(JJ 
$strJJ 4
,JJ4 5
$strJJ6 =
,JJ= >
emailJJ? D
,JJD E
$strJJF L
,JJL M
tokenJJN S
)JJS T
;JJT U
awaitKK 
emailServiceKK 
.KK "
SendPasswordResetAsyncKK 1
(KK1 2
emailKK2 7
,KK7 8
linkKK9 =
,KK= >
cancellationTokenKK? P
)KKP Q
;KKQ R
returnMM 
newMM "
AccountOperationResultMM )
(MM) *
trueMM* .
)MM. /
;MM/ 0
}NN 
publicPP 

asyncPP 
TaskPP 
<PP "
AccountOperationResultPP ,
>PP, -
ResetPasswordAsyncPP. @
(PP@ A
stringQQ 
emailQQ 
,QQ 
stringRR 
encodedCodeRR 
,RR 
stringSS 
newPasswordSS 
,SS 
CancellationTokenTT 
cancellationTokenTT +
=TT, -
defaultTT. 5
)TT5 6
{UU 
varVV 
userVV 
=VV 
awaitVV 
userManagerVV $
.VV$ %
FindByEmailAsyncVV% 5
(VV5 6
emailVV6 ;
)VV; <
;VV< =
ifWW 

(WW 
userWW 
isWW 
nullWW 
)WW 
returnXX 
newXX "
AccountOperationResultXX -
(XX- .
falseXX. 3
,XX3 4
$strXX5 M
)XXM N
;XXN O
stringZZ 
codeZZ 
;ZZ 
try[[ 
{\\ 	
code]] 
=]] 
Encoding]] 
.]] 
UTF8]]  
.]]  !
	GetString]]! *
(]]* +
WebEncoders]]+ 6
.]]6 7
Base64UrlDecode]]7 F
(]]F G
encodedCode]]G R
)]]R S
)]]S T
;]]T U
}^^ 	
catch__ 
(__ 
FormatException__ 
)__ 
{`` 	
returnaa 
newaa "
AccountOperationResultaa -
(aa- .
falseaa. 3
,aa3 4
$straa5 U
)aaU V
;aaV W
}bb 	
vardd 
resultdd 
=dd 
awaitdd 
userManagerdd &
.dd& '
ResetPasswordAsyncdd' 9
(dd9 :
userdd: >
,dd> ?
codedd@ D
,ddD E
newPasswordddF Q
)ddQ R
;ddR S
returnee 
resultee 
.ee 
	Succeededee 
?ff 
newff "
AccountOperationResultff (
(ff( )
trueff) -
,ff- .
UserIdff/ 5
:ff5 6
userff7 ;
.ff; <
Idff< >
)ff> ?
:gg 
newgg "
AccountOperationResultgg (
(gg( )
falsegg) .
,gg. /
stringgg0 6
.gg6 7
Joingg7 ;
(gg; <
$strgg< @
,gg@ A
resultggB H
.ggH I
ErrorsggI O
.ggO P
SelectggP V
(ggV W
eggW X
=>ggY [
egg\ ]
.gg] ^
Descriptiongg^ i
)ggi j
)ggj k
)ggk l
;ggl m
}hh 
privatejj 
stringjj 
	BuildLinkjj 
(jj 
stringjj #
pagejj$ (
,jj( )
stringjj* 0
idParamjj1 8
,jj8 9
stringjj: @
idValuejjA H
,jjH I
stringjjJ P
	codeParamjjQ Z
,jjZ [
stringjj\ b
	codeValuejjc l
)jjl m
{kk 
varll 
issuerll 
=ll 
configll 
[ll 
$strll (
]ll( )
?ll) *
.ll* +
TrimEndll+ 2
(ll2 3
$charll3 6
)ll6 7
??ll8 :
$strll; S
;llS T
varmm 
encodedCodemm 
=mm 
WebEncodersmm %
.mm% &
Base64UrlEncodemm& 5
(mm5 6
Encodingmm6 >
.mm> ?
UTF8mm? C
.mmC D
GetBytesmmD L
(mmL M
	codeValuemmM V
)mmV W
)mmW X
;mmX Y
returnnn 
$"nn 
{nn 
issuernn 
}nn 
$strnn 
{nn 
pagenn 
}nn  
$strnn  !
{nn! "
idParamnn" )
}nn) *
$strnn* +
{nn+ ,
Urinn, /
.nn/ 0
EscapeDataStringnn0 @
(nn@ A
idValuennA H
)nnH I
}nnI J
$strnnJ K
{nnK L
	codeParamnnL U
}nnU V
$strnnV W
{nnW X
encodedCodennX c
}nnc d
"nnd e
;nne f
}oo 
}pp √$
^/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Application/Services/AuthEmailService.cs
	namespace 	
	GeekOAuth
 
. 
Application 
.  
Services  (
;( )
public

 
sealed

 
class

 
AuthEmailService

 $
(

$ %
IConfiguration

% 3
config

4 :
,

: ;
IHostEnvironment

< L
environment

M X
)

X Y
:

Z [
IAuthEmailService

\ m
{ 
private 
static 
readonly 
Serilog #
.# $
ILogger$ +
Logger, 2
=3 4
Log5 8
.8 9

ForContext9 C
<C D
AuthEmailServiceD T
>T U
(U V
)V W
;W X
public 

Task &
SendEmailConfirmationAsync *
(* +
string+ 1
email2 7
,7 8
string9 ?
confirmationLink@ P
,P Q
CancellationTokenR c
cancellationTokend u
=v w
defaultx 
)	 Ä
=>
Å É
	SendAsync 
( 
email 
, 
$str 4
,4 5
$"6 8
$str8 O
{O P
confirmationLinkP `
}` a
"a b
,b c
cancellationTokend u
)u v
;v w
public 

Task "
SendPasswordResetAsync &
(& '
string' -
email. 3
,3 4
string5 ;
	resetLink< E
,E F
CancellationTokenG X
cancellationTokenY j
=k l
defaultm t
)t u
=>v x
	SendAsync 
( 
email 
, 
$str 3
,3 4
$"5 7
$str7 O
{O P
	resetLinkP Y
}Y Z
"Z [
,[ \
cancellationToken] n
)n o
;o p
private 
async 
Task 
	SendAsync  
(  !
string! '
to( *
,* +
string, 2
subject3 :
,: ;
string< B
bodyC G
,G H
CancellationTokenI Z
cancellationToken[ l
)l m
{ 
if 

( 
environment 
. 
IsDevelopment %
(% &
)& '
||( *
string+ 1
.1 2
IsNullOrWhiteSpace2 D
(D E
configE K
[K L
$strL W
]W X
)X Y
)Y Z
{ 	
Logger 
. 
Information 
( 
$str \
,\ ]
to^ `
,` a
subjectb i
,i j
bodyk o
)o p
;p q
return 
; 
} 	
using 
var 
client 
= 
new 

SmtpClient )
() *
config* 0
[0 1
$str1 <
]< =
,= >
int? B
.B C
ParseC H
(H I
configI O
[O P
$strP [
][ \
??] _
$str` e
,e f
Systemg m
.m n
Globalizationn {
.{ |
CultureInfo	| á
.
á à
InvariantCulture
à ò
)
ò ô
)
ô ö
{ 	
	EnableSsl 
= 
true 
, 
Credentials 
= 
new 
NetworkCredential /
(/ 0
config0 6
[6 7
$str7 B
]B C
,C D
configE K
[K L
$strL [
][ \
)\ ]
,] ^
}   	
;  	 

using"" 
var"" 
message"" 
="" 
new"" 
MailMessage""  +
(""+ ,
config"", 2
[""2 3
$str""3 >
]""> ?
??""@ B
config""C I
[""I J
$str""J U
]""U V
!""V W
,""W X
to""Y [
,""[ \
subject""] d
,""d e
body""f j
)""j k
;""k l
await## 
client## 
.## 
SendMailAsync## "
(##" #
message### *
,##* +
cancellationToken##, =
)##= >
;##> ?
}$$ 
}%% ı.
Y/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Application/Services/AuditLogger.cs
	namespace 	
	GeekOAuth
 
. 
Application 
.  
Services  (
;( )
public 
sealed 
class 
AuditLogger 
:  !
IAuditLogger" .
{ 
private 
static 
readonly 
Serilog #
.# $
ILogger$ +
Logger, 2
=3 4
Log5 8
.8 9

ForContext9 C
(C D
$strD S
,S T
$strU \
)\ ]
;] ^
public

 

void

 
LoginSuccess

 
(

 
string

 #
userId

$ *
,

* +
string

, 2
ip

3 5
,

5 6
string

7 =
?

= >
clientId

? G
)

G H
=>

I K
Logger 
. 
Information 
( 
$str 2
,2 3
new4 7
{8 9
UserId: @
=A B
userIdC I
,I J
IPK M
=N O
ipP R
,R S
ClientIdT \
=] ^
clientId_ g
,g h
	Timestampi r
=s t
DateTimeOffset	u É
.
É Ñ
UtcNow
Ñ ä
}
ã å
)
å ç
;
ç é
public 

void 
LoginFailure 
( 
string #
email$ )
,) *
string+ 1
ip2 4
,4 5
string6 <
reason= C
,C D
intE H
lockoutCountI U
)U V
=>W Y
Logger 
. 
Warning 
( 
$str .
,. /
new0 3
{4 5
Email6 ;
=< =
email> C
,C D
IPE G
=H I
ipJ L
,L M
ReasonN T
=U V
reasonW ]
,] ^
LockoutCount_ k
=l m
lockoutCountn z
,z {
	Timestamp	| Ö
=
Ü á
DateTimeOffset
à ñ
.
ñ ó
UtcNow
ó ù
}
û ü
)
ü †
;
† °
public 

void 
TwoFactorSuccess  
(  !
string! '
userId( .
,. /
string0 6
ip7 9
)9 :
=>; =
Logger 
. 
Information 
( 
$str 6
,6 7
new8 ;
{< =
UserId> D
=E F
userIdG M
,M N
IPO Q
=R S
ipT V
,V W
	TimestampX a
=b c
DateTimeOffsetd r
.r s
UtcNows y
}z {
){ |
;| }
public 

void 
TwoFactorFailure  
(  !
string! '
userId( .
,. /
string0 6
ip7 9
)9 :
=>; =
Logger 
. 
Warning 
( 
$str 2
,2 3
new4 7
{8 9
UserId: @
=A B
userIdC I
,I J
IPK M
=N O
ipP R
,R S
	TimestampT ]
=^ _
DateTimeOffset` n
.n o
UtcNowo u
}v w
)w x
;x y
public 

void 
TokenIssued 
( 
string "
	grantType# ,
,, -
string. 4
clientId5 =
,= >
string? E
?E F
userIdG M
,M N
IEnumerableO Z
<Z [
string[ a
>a b
scopesc i
)i j
=>k m
Logger 
. 
Information 
( 
$str 1
,1 2
new3 6
{7 8
	GrantType9 B
=C D
	grantTypeE N
,N O
ClientIdP X
=Y Z
clientId[ c
,c d
UserIde k
=l m
userIdn t
,t u
Scopesv |
=} ~
scopes	 Ö
,
Ö Ü
	Timestamp
á ê
=
ë í
DateTimeOffset
ì °
.
° ¢
UtcNow
¢ ®
}
© ™
)
™ ´
;
´ ¨
public 

void 
TokenRevoked 
( 
string #
token$ )
,) *
string+ 1
?1 2
clientId3 ;
); <
=>= ?
Logger 
. 
Information 
( 
$str 2
,2 3
new4 7
{8 9
Token: ?
=@ A
tokenB G
[G H
..H J
MathJ N
.N O
MinO R
(R S
$numS T
,T U
tokenV [
.[ \
Length\ b
)b c
]c d
+e f
$strg j
,j k
ClientIdl t
=u v
clientIdw 
,	 Ä
	Timestamp
Å ä
=
ã å
DateTimeOffset
ç õ
.
õ ú
UtcNow
ú ¢
}
£ §
)
§ •
;
• ¶
public 

void 
ClientRegistered  
(  !
string! '
clientId( 0
)0 1
=>2 4
Logger 
. 
Information 
( 
$str 6
,6 7
new8 ;
{< =
ClientId> F
=G H
clientIdI Q
,Q R
	TimestampS \
=] ^
DateTimeOffset_ m
.m n
UtcNown t
}u v
)v w
;w x
} †#
g/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Application/Security/UserAuthenticationService.cs
	namespace 	
	GeekOAuth
 
. 
Application 
.  
Security  (
;( )
public 
sealed 
class %
UserAuthenticationService -
(- .
IUserRepository 
userRepository "
," #
SignInManager		 
<		 
ApplicationUser		 !
>		! "
signInManager		# 0
,		0 1
UserManager

 
<

 
ApplicationUser

 
>

  
userManager

! ,
,

, -
ILookupNormalizer 
lookupNormalizer &
,& '&
TimingSafePasswordVerifier 
timingVerifier -
)- .
:/ 0&
IUserAuthenticationService1 K
{ 
public 

async 
Task 
< '
AuthenticationAttemptResult 1
>1 2
SignInAsync3 >
(> ?
string 
email 
, 
string 
password 
, 
bool 

rememberMe 
, 
CancellationToken 
cancellationToken +
=, -
default. 5
)5 6
{ 
var 
normalizedEmail 
= 
lookupNormalizer .
.. /
NormalizeEmail/ =
(= >
email> C
)C D
;D E
if 

( 
string 
. 
IsNullOrEmpty  
(  !
normalizedEmail! 0
)0 1
)1 2
{ 	
timingVerifier 
.  
RunDummyVerification /
(/ 0
password0 8
)8 9
;9 :
return 
new '
AuthenticationAttemptResult 2
(2 3
SignInResult3 ?
.? @
Failed@ F
,F G
nullH L
,L M
trueN R
)R S
;S T
} 	
var 
user 
= 
await 
userRepository '
.' (
FindByEmailAsync( 8
(8 9
normalizedEmail9 H
)H I
;I J
if 

( 
user 
is 
null 
) 
{ 	
timingVerifier 
.  
RunDummyVerification /
(/ 0
password0 8
)8 9
;9 :
return 
new '
AuthenticationAttemptResult 2
(2 3
SignInResult3 ?
.? @
Failed@ F
,F G
nullH L
,L M
trueN R
)R S
;S T
}   	
if"" 

("" 
!"" 
user"" 
."" 
EmailConfirmed""  
)""  !
{## 	
timingVerifier$$ 
.$$  
RunDummyVerification$$ /
($$/ 0
password$$0 8
)$$8 9
;$$9 :
return%% 
new%% '
AuthenticationAttemptResult%% 2
(%%2 3
SignInResult%%3 ?
.%%? @

NotAllowed%%@ J
,%%J K
user%%L P
,%%P Q
true%%R V
)%%V W
;%%W X
}&& 	
if(( 

((( 
await(( 
userManager(( 
.(( 
IsLockedOutAsync(( .
(((. /
user((/ 3
)((3 4
)((4 5
{)) 	
return** 
new** '
AuthenticationAttemptResult** 2
(**2 3
SignInResult**3 ?
.**? @
	LockedOut**@ I
,**I J
user**K O
,**O P
false**Q V
)**V W
;**W X
}++ 	
var-- 
result-- 
=-- 
await-- 
signInManager-- (
.--( )
PasswordSignInAsync--) <
(--< =
user.. 
,.. 
password// 
,// 

rememberMe00 
,00 
lockoutOnFailure11 
:11 
true11 "
)11" #
;11# $
return33 
new33 '
AuthenticationAttemptResult33 .
(33. /
result33/ 5
,335 6
user337 ;
,33; <
false33= B
)33B C
;33C D
}44 
}55 ‡
h/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Application/Security/TimingSafePasswordVerifier.cs
	namespace 	
	GeekOAuth
 
. 
Application 
.  
Security  (
;( )
public

 
sealed

 
class

 &
TimingSafePasswordVerifier

 .
{ 
private 
static 
readonly 
PasswordHasher *
<* +
ApplicationUser+ :
>: ;
Verifier< D
=E F
newG J
(J K
)K L
;L M
private 
readonly 
string 

_dummyHash &
;& '
public 
&
TimingSafePasswordVerifier %
(% & 
IServiceScopeFactory& :
scopeFactory; G
)G H
{ 
using 
var 
scope 
= 
scopeFactory &
.& '
CreateScope' 2
(2 3
)3 4
;4 5
var 
passwordHasher 
= 
scope "
." #
ServiceProvider# 2
.2 3
GetRequiredService3 E
<E F
IPasswordHasherF U
<U V
ApplicationUserV e
>e f
>f g
(g h
)h i
;i j

_dummyHash 
= 
passwordHasher #
.# $
HashPassword$ 0
(0 1
new 
ApplicationUser 
{  !
Id" $
=% &
Guid' +
.+ ,
Empty, 1
.1 2
ToString2 :
(: ;
); <
}= >
,> ?
$str 1
)1 2
;2 3
} 
public 

void  
RunDummyVerification $
($ %
string% +
password, 4
)4 5
=>6 8
Verifier 
.  
VerifyHashedPassword %
(% &
new 
ApplicationUser 
{  !
Id" $
=% &
Guid' +
.+ ,
Empty, 1
.1 2
ToString2 :
(: ;
); <
}= >
,> ?

_dummyHash 
, 
password 
) 
; 
} ’
/Users/jeffmartin/development/GeekOAuth/src/GeekOAuth.Application/DependencyInjection/ApplicationServiceCollectionExtensions.cs
	namespace 	
	GeekOAuth
 
. 
Application 
.  
DependencyInjection  3
;3 4
public		 
static		 
class		 2
&ApplicationServiceCollectionExtensions		 :
{

 
public 

static 
IServiceCollection $#
AddGeekOAuthApplication% <
(< =
this= A
IServiceCollectionB T
servicesU ]
)] ^
{ 
services 
. 
AddSingleton 
< &
TimingSafePasswordVerifier 8
>8 9
(9 :
): ;
;; <
services 
. 
	AddScoped 
< &
IUserAuthenticationService 5
,5 6%
UserAuthenticationService7 P
>P Q
(Q R
)R S
;S T
services 
. 
	AddScoped 
< 
IUserAccountService .
,. /
UserAccountService0 B
>B C
(C D
)D E
;E F
services 
. 
AddSingleton 
< 
IAuthEmailService /
,/ 0
AuthEmailService1 A
>A B
(B C
)C D
;D E
services 
. 
AddSingleton 
< 
IAuditLogger *
,* +
AuditLogger, 7
>7 8
(8 9
)9 :
;: ;
return 
services 
; 
} 
} 