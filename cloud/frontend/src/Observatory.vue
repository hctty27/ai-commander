<template>
  <svg width="0" height="0" xmlns="http://www.w3.org/2000/svg">
    <defs>
      <linearGradient id="twilight" x2="0" y2="1">
        <stop stop-color="#171549"/><stop offset=".34" stop-color="#413299"/>
        <stop offset=".62" stop-color="#8767e8"/><stop offset=".82" stop-color="#f2a2ce"/>
        <stop offset="1" stop-color="#ffdcad"/>
      </linearGradient>
      <radialGradient id="halo">
        <stop stop-color="#ffedf6" stop-opacity=".48"/><stop offset="1" stop-color="#dbb8ff" stop-opacity="0"/>
      </radialGradient>
      <linearGradient id="planet" x1=".25" y1=".06" x2=".56" y2=".98">
        <stop stop-color="#fffae7"/><stop offset=".48" stop-color="#ffdfed"/>
        <stop offset=".95" stop-color="#e3bbff" stop-opacity=".5"/>
      </linearGradient>
      <linearGradient id="ridge" x2="0" y2="1">
        <stop stop-color="#7051b1"/><stop offset="1" stop-color="#b182ce"/>
      </linearGradient>
      <linearGradient id="lake" x2="0" y2="1">
        <stop stop-color="#ffc6c8"/><stop offset=".36" stop-color="#ae88f2"/><stop offset="1" stop-color="#4c429f"/>
      </linearGradient>
      <linearGradient id="dish" x2=".86" y2=".36">
        <stop stop-color="#765ed0"/><stop offset=".65" stop-color="#262066"/><stop offset="1" stop-color="#141348"/>
      </linearGradient>
      <linearGradient id="comet">
        <stop stop-color="white" stop-opacity="0"/><stop offset="1" stop-color="#fff6d9"/>
      </linearGradient>
      <path id="star" d="M0-9 1.5-1.6 8 0 1.5 1.6 0 9-1.5 1.6-8 0-1.5-1.6Z" fill="#fffbe4"/>
      <pattern id="stars" patternUnits="userSpaceOnUse" width="327" height="283">
        <path stroke="#f7eaff" stroke-linecap="round" stroke-width="2.6" d="M33 103h0m58 131h0M183 78h0m24 97h0M304 16h0M48 37h0m-14 240h0M277 233h0"/>
        <path opacity=".7" stroke="#eeeaff" stroke-linecap="round" stroke-width="1.6" d="M61 115h0M77 31h0M11 185h0M116 7h0M80 270h0M14 112h0M244 92h0m10 12h0m20 40h0M127 149h0m57 60h0M216 49h0M301 131h0M198 231h0M272 251h0M98 181h0M115 50h0M68 210h0M225 137h0M110 214h0M310 276h0M24 42h0M134 239h0"/>
      </pattern>
      <path id="fir" d="M0-90-3-73-6-67-3-68-10-54-5-55-13-42-8-44-17-28-10-30-20-14-13-16-23-3-3-7-3 0H3V-7L21-3 12-16 19-14 10-31 15-29 7-45 12-43 5-56 9-54 3-68 5-66 2-76Z"/>
      <g id="grove">
        <use href="#fir" transform="translate(0 2) scale(.6)"/><use href="#fir" x="20"/>
        <use href="#fir" transform="translate(40 0) scale(.74)"/><use href="#fir" transform="translate(53 2) scale(.5)"/>
        <use href="#fir" transform="translate(68 1) scale(.88)"/><use href="#fir" transform="translate(83 0) scale(.48)"/>
        <use href="#fir" transform="translate(97 1) scale(.65)"/>
      </g>
      <g id="forest">
        <use href="#grove"/><use href="#grove" transform="translate(215) scale(-1 .8)"/>
        <use href="#grove" transform="translate(222) scale(.8 .64)"/><use href="#grove" x="308"/>
      </g>
      <g id="observatory">
        <path fill="#171549" d="M-800-900H1600V1600H-800Z"/>
        <path fill="url(#twilight)" d="M-800-75H1600V655H-800Z"/>
        <path fill="url(#stars)" d="M-800-900H1600V529H-800Z"/>
        <circle cx="536" cy="356" r="319" fill="url(#halo)"/>
        <g transform="rotate(-23 536 356)" fill="none" stroke="#ffecfe">
          <ellipse cx="536" cy="356" rx="255" ry="36" opacity=".45"/>
          <ellipse cx="536" cy="356" rx="217" ry="29" opacity=".52" stroke-width="4"/>
          <circle cx="725" cy="332" r="4" fill="white"/>
        </g>
        <circle cx="536" cy="356" r="104" fill="url(#planet)"/>
        <g transform="rotate(-23 536 356)" fill="none" stroke="#ffeffc">
          <path d="M281 356a255 36 0 0 0 510 0"/>
          <path d="M319 356a217 29 0 0 0 434 0" stroke-width="4"/>
          <path d="M301 356a235 32 0 0 0 470 0" opacity=".85"/>
        </g>
        <use href="#star" x="168" y="348"/><use href="#star" x="371" y="185"/>
        <use href="#star" x="723" y="403"/><use href="#star" x="93" y="189"/>
        <use href="#star" transform="translate(440 259) scale(.55)"/><use href="#star" transform="translate(654 111) scale(.7)"/>
        <use href="#star" transform="translate(212 425) scale(.65)"/><use href="#star" x="89" y="498"/>
        <path fill="url(#comet)" transform="translate(318 210) rotate(154)" d="M0 0 151-1.4v2.8Z"/>
        <path fill="url(#comet)" transform="translate(825 112) rotate(154)" d="M0 0 138-1v2Z"/>
        <path fill="url(#comet)" transform="translate(420 316) rotate(154)" d="M0 0 102-1v2Z"/>
        <g fill="#ffd0e4" opacity=".48">
          <path d="M-500 433H58l32 8h45l24 9 104 7H-500ZM-260 487H149l21 5h55l28 6H-260ZM-40 516H300l-52 3H-40Z"/>
          <path d="M1600 438H818l-66 12-39 1-38 8-88 9H1600ZM1600 473H727l-83 5h956ZM1408 491H605l-25 6-91 7h919Z"/>
        </g>
        <path fill="#fbd0d7" d="M559 521h228l27-6H650l-20 3ZM414 550h220l-31-5H490ZM-300 542H96l-26-6h-370Z"/>
        <path fill="#be89ca" d="M-600 623-30 493l49 25 34-5 128 54 63-19 94 22 58-11 14 5 29-8 54 23 67-15 27 6 82-36 25 5 61-22 73 17 105-48 667 106v106H-600Z"/>
        <path fill="url(#ridge)" d="M-650 655 10 541l21 8 76-22 66 49 77-34 144 71 99 14 68-30 29-4 44-39 16 3 47-49 17 9 14 16 22 4 31 29 109-27 111-75 599 128v133H-650Z"/>
        <path fill="#f1b8db" d="m697 508-47 49-16-3-44 39-29 4-68 30 87-25 25-3 19-15 6 3 17-14 19-4 11-31 2 7Zm-590 19 66 49-32-11-18-16-4 6-9-17-30 5Z"/>
        <path fill="#584699" d="m697 508 17 9 14 16 22 4 31 29-36-15 5 10-27-16 13 32-29-29ZM-400 565l371-45 206 80 84-6 114 28 47 28h-822Z"/>
        <path fill="#a572bb" d="M-200 646 52 598l75 20 110-43 75 29 41 3 65 23 23-5 47 9 63-18 41 2 134-30 93 19 501-10v83H-200Z"/>
        <path fill="url(#lake)" d="M-800 646H1600V956H-800Z"/>
        <path fill="#ffe4c9" d="M318 651h277l-204 3 141 4-78 2 112 3-193 2 93-4-159-4 146-3Zm124 20h139l-58 2Zm-90 8h153l-80 2Zm91 4h91l-33 3Zm-89 12h204l-97 2Zm122 8h56l-54 3Zm57 24h114l-66 2Zm-94 7h77l-24 3Z"/>
        <path fill="#8a69bc" d="M428 646h-82l-63-10-115-28-83 9-568-31v80H277l89-4-65-7Zm116 0 57-14 43-3 98-30 497-65v126H703l-96-2 37-4Z"/>
        <g fill="#4c388b">
          <path d="m515 684 64-17 28-1 50-22 70-11 152-61 520-5v126H742Z"/>
          <use href="#forest" transform="translate(599 679) rotate(-17) scale(.38 .28)"/>
          <use href="#forest" transform="translate(707 652) rotate(-21) scale(.63 .53)"/>
        </g>
        <g fill="#332878">
          <path d="m-620 536 633 93 113 14 131 66 157 43 44 53h-1078Zm1106 236 43-22 85-9 53-38 31-3 150-45 573-43v196H486Z"/>
          <use href="#forest" transform="translate(598 761) rotate(-20) scale(.65 .46)"/>
          <use href="#forest" transform="translate(-12 665) rotate(10) scale(.66 .5)"/>
        </g>
        <g fill="#181643" stroke="#181643" stroke-linejoin="round">
          <path d="M132 708v-43h112v43Zm14-43v-8h46v8Zm52-16h38l22 62h-89Z"/>
          <path d="m183 708 23-106h22l23 106Zm28-43h15l-10-38Z" fill-rule="evenodd"/>
          <path d="M126 665h132m-145 19v-94m-7 23h14m-7 11-14 68m14-68 14 68m31-33v-49m-7 18h14m111 74v-49m-10 15h22" fill="none" stroke-width="3"/>
          <path d="M139 673h7v5h-7Zm11 0h7v5h-7Zm12 0h7v5h-7Zm66 4h11v17h-11Z" fill="#ffca8c" stroke="none"/>
          <circle cx="113" cy="589" r="3" fill="#ff896b" stroke="none"/>
          <path d="M181 633h67v8h-67Zm4-5h59v5h-59Z"/>
          <circle cx="216" cy="610" r="19"/><circle cx="216" cy="610" r="11" fill="#524294"/>
          <g transform="translate(258 543) rotate(33)">
            <path d="M-132 0Q0 172 132 0L60 57 27 80h-54l-33-23Z" stroke-width="4"/>
            <path d="M-132 0Q0 156 132 0Z" fill="url(#dish)" stroke-width="3"/>
            <path d="M-111 5Q-65 71 0 76M-83 2Q-48 62 0 76M-36 2Q-32 66 0 76M28 0Q19 69 0 76M80 1Q52 60 0 76M-61 59h122" fill="none" stroke-width="3"/>
            <ellipse rx="134" ry="17" fill="#9e83e0" stroke="#ffe0ee" stroke-width="3"/>
            <path d="M-129 0Q0-32 129 0Q0-11-129 0Z" fill="#574294" stroke="none"/>
            <path d="M-113 0 0-80 113 0M-40 16 0-80l40 96M0-80V0" fill="none" stroke-width="3"/>
            <path d="M-8-87H8v18H-8ZM-3-97H3v10H-3Z"/>
            <circle cy="-98" r="3.5" stroke="none" fill="#fff7db"/>
          </g>
        </g>
        <g fill="#191544">
          <path d="M-800 600 70 677l64 10 16 8h77l27 5h38l21 12 28 6 16 17 45 17 60 47 93 20 310-82 735-136v940H-800Z"/>
          <use href="#forest" transform="translate(-130 689) rotate(5) scale(.58 .71)"/>
          <use href="#grove" transform="translate(303 723) rotate(12) scale(.42 .42)"/>
          <use href="#forest" transform="translate(353 761) rotate(27) scale(.57 .4)"/>
          <use href="#forest" transform="translate(505 844) rotate(-12) scale(.94 .9)"/>
        </g>
        <path fill="#483586" d="m233 695 22 4h36l24 11 24 7 20 18 38 16-51-11-26-13-25-3 12 12-36-16 32 6-10-11Zm-48 11h68l27 11-32-6Z"/>
        <g fill="#0f1033">
          <path d="M-800 616 28 749l173 83 141 23 138 48 154-43 200-66 766-160v966H-800Z"/>
          <use href="#forest" transform="translate(-140 720) rotate(21) scale(1.65 1.35)"/>
          <use href="#fir" transform="translate(38 800) scale(2.4 2.9)"/>
          <use href="#forest" transform="translate(482 944) rotate(-19) scale(1.38 1.65)"/>
          <use href="#fir" transform="translate(765 857) scale(2.2 2.95)"/>
          <use href="#fir" transform="translate(696 852) scale(1.68 2.1)"/>
        </g>
      </g>
    </defs>
  </svg>
</template>
